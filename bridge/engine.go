// SPDX-License-Identifier: MIT
package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const maxPacket = 2048

var errFull = errors.New("CyPVPN bounded queue full")

type wirePacket struct {
	peer [32]byte
	data []byte
}
type endpoint struct{ id [32]byte }

func (e endpoint) ClearSrc()           {}
func (e endpoint) SrcToString() string { return "" }
func (e endpoint) DstToString() string { return hex.EncodeToString(e.id[:]) }
func (e endpoint) DstToBytes() []byte  { return e.id[:] }
func (e endpoint) DstIP() netip.Addr   { var a [16]byte; copy(a[:], e.id[:]); return netip.AddrFrom16(a) }
func (e endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

type queueBind struct {
	mu   sync.Mutex
	done chan struct{}
	in   chan wirePacket
	out  chan wirePacket
}

func newBind() *queueBind {
	return &queueBind{in: make(chan wirePacket, 256), out: make(chan wirePacket, 256)}
}
func (b *queueBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	done := make(chan struct{})
	b.done = done
	receive := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-done:
			return 0, net.ErrClosed
		case p := <-b.in:
			sizes[0] = copy(bufs[0], p.data)
			eps[0] = endpoint{p.peer}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{receive}, port, nil
}
func (b *queueBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done != nil {
		close(b.done)
		b.done = nil
	}
	return nil
}
func (b *queueBind) SetMark(mark uint32) error {
	if mark != 0 {
		return errors.New("marks unsupported by scoped bind")
	}
	return nil
}
func (b *queueBind) BatchSize() int { return 1 }
func (b *queueBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	v, e := hex.DecodeString(s)
	if e != nil || len(v) != 32 {
		return nil, errors.New("endpoint must be authenticated PeerId")
	}
	var id [32]byte
	copy(id[:], v)
	return endpoint{id}, nil
}
func (b *queueBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	for _, p := range bufs {
		if len(p) > maxPacket {
			return errors.New("wire packet too large")
		}
		select {
		case b.out <- wirePacket{e.id, append([]byte(nil), p...)}:
		default:
			return errFull
		}
	}
	return nil
}

type memoryTun struct {
	in, out chan []byte
	done    chan struct{}
	events  chan tun.Event
	once    sync.Once
	mtu     int
}

func newTun(mtu int) *memoryTun {
	return &memoryTun{in: make(chan []byte, 256), out: make(chan []byte, 256), done: make(chan struct{}), events: make(chan tun.Event, 1), mtu: mtu}
}
func (t *memoryTun) File() *os.File           { return nil }
func (t *memoryTun) Name() (string, error)    { return "cypvpn-memory", nil }
func (t *memoryTun) MTU() (int, error)        { return t.mtu, nil }
func (t *memoryTun) BatchSize() int           { return 1 }
func (t *memoryTun) Events() <-chan tun.Event { return t.events }
func (t *memoryTun) Close() error             { t.once.Do(func() { close(t.done); close(t.events) }); return nil }
func (t *memoryTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.done:
		return 0, os.ErrClosed
	case p := <-t.in:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	}
}
func (t *memoryTun) Write(bufs [][]byte, offset int) (int, error) {
	for i, p := range bufs {
		select {
		case <-t.done:
			return i, os.ErrClosed
		case t.out <- append([]byte(nil), p[offset:]...):
		default:
			return i, errFull
		}
	}
	return len(bufs), nil
}

// Each authenticated transport peer gets an upstream WireGuard Device containing
// exactly its authorized public key. This binds the outer PeerId to the WG key,
// without modifying upstream handshake code or allowing cross-peer endpoint roaming.
// All devices of a Network share its local identity and its single virtual interface.
type peerDevice struct {
	dev       *device.Device
	bind      *queueBind
	input     *memoryTun
	pub       string
	addresses []netip.Addr
}
type engine struct {
	bind    *queueBind
	mem     *memoryTun
	tun     tun.Device
	key     []byte
	mtu     int
	mu      sync.RWMutex
	writeMu sync.Mutex
	peers   map[[32]byte]*peerDevice
	done    chan struct{}
	once    sync.Once
	workers sync.WaitGroup
}
type peerTun struct {
	*memoryTun
	parent *engine
}

func (t *peerTun) Write(bufs [][]byte, offset int) (int, error) {
	t.parent.writeMu.Lock()
	defer t.parent.writeMu.Unlock()
	return t.parent.tun.Write(bufs, offset)
}
func makeEngine(key []byte, t tun.Device) (*engine, error) {
	mtu, err := t.MTU()
	if err != nil {
		return nil, err
	}
	m, _ := t.(*memoryTun)
	e := &engine{bind: newBind(), mem: m, tun: t, key: append([]byte(nil), key...), mtu: mtu, peers: make(map[[32]byte]*peerDevice), done: make(chan struct{})}
	e.workers.Add(2)
	go func() {
		defer e.workers.Done()
		bufs := make([][]byte, t.BatchSize())
		sizes := make([]int, len(bufs))
		for i := range bufs {
			bufs[i] = make([]byte, maxPacket)
		}
		for {
			n, err := t.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				p := bufs[i][:sizes[i]]
				var dst netip.Addr
				if len(p) >= 20 && p[0]>>4 == 4 {
					var a [4]byte
					copy(a[:], p[16:20])
					dst = netip.AddrFrom4(a)
				} else if len(p) >= 40 && p[0]>>4 == 6 {
					var a [16]byte
					copy(a[:], p[24:40])
					dst = netip.AddrFrom16(a)
				} else {
					continue
				}
				e.mu.RLock()
				for _, peer := range e.peers {
					for _, a := range peer.addresses {
						if a == dst {
							select {
							case peer.input.in <- append([]byte(nil), p...):
							default:
							}
						}
					}
				}
				e.mu.RUnlock()
			}
		}
	}()
	go func() {
		defer e.workers.Done()
		for {
			select {
			case <-e.done:
				return
			case p := <-e.bind.in:
				e.mu.RLock()
				peer := e.peers[p.peer]
				if peer != nil {
					select {
					case peer.bind.in <- p:
					default:
					}
				}
				e.mu.RUnlock()
			}
		}
	}()
	return e, nil
}
func (e *engine) Close() {
	e.once.Do(func() {
		close(e.done)
		e.tun.Close()
		e.mu.Lock()
		for _, p := range e.peers {
			p.dev.Close()
		}
		clear(e.peers)
		for i := range e.key {
			e.key[i] = 0
		}
		e.mu.Unlock()
		e.workers.Wait()
	})
}
func (e *engine) handshakes() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	n := 0
	for _, p := range e.peers {
		s, err := p.dev.IpcGet()
		if err != nil {
			continue
		}
		for _, l := range strings.Split(s, "\n") {
			if strings.HasPrefix(l, "last_handshake_time_sec=") && strings.TrimPrefix(l, "last_handshake_time_sec=") != "0" {
				n++
			}
		}
	}
	return n
}
func (e *engine) remove(pub string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for id, p := range e.peers {
		if p.pub == pub {
			p.dev.Close()
			delete(e.peers, id)
		}
	}
}
func keyPair() (priv, pub [32]byte, err error) {
	if _, err = rand.Read(priv[:]); err != nil {
		return
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	var p []byte
	p, err = curve25519.X25519(priv[:], curve25519.Basepoint)
	copy(pub[:], p)
	return
}
func (e *engine) peer(id, pub, ip4, ip6 string) error {
	if _, err := e.bind.ParseEndpoint(id); err != nil {
		return err
	}
	p, err := hex.DecodeString(pub)
	if err != nil || len(p) != 32 {
		return errors.New("invalid public key")
	}
	cfg := "public_key=" + pub + "\nreplace_allowed_ips=true\nendpoint=" + id + "\n"
	for _, s := range []string{ip4, ip6} {
		if s == "" {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return err
		}
		cfg += fmt.Sprintf("allowed_ip=%s/%d\n", a, a.BitLen())
	}
	var idBytes [32]byte
	raw, _ := hex.DecodeString(id)
	copy(idBytes[:], raw)
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.peers) >= 63 {
		return errors.New("peer budget exhausted")
	}
	if old := e.peers[idBytes]; old != nil {
		old.dev.Close()
		delete(e.peers, idBytes)
	}
	input := newTun(e.mtu)
	input.in = make(chan []byte, 16)
	b := newBind()
	b.out = e.bind.out
	d := device.NewDevice(&peerTun{input, e}, b, device.NewLogger(device.LogLevelSilent, ""))
	d.DisableSomeRoamingForBrokenMobileSemantics()
	if err := d.IpcSet("private_key=" + hex.EncodeToString(e.key) + "\n" + cfg); err != nil {
		d.Close()
		return err
	}
	if err := d.Up(); err != nil {
		d.Close()
		return err
	}
	addresses := []netip.Addr{}
	for _, s := range []string{ip4, ip6} {
		if s != "" {
			a, _ := netip.ParseAddr(s)
			addresses = append(addresses, a)
		}
	}
	e.peers[idBytes] = &peerDevice{d, b, input, pub, addresses}
	return nil
}
func main() {}
