package main

import (
	"bytes"
	"encoding/hex"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthenticatedPeerBindingAllowedIPsReplay(t *testing.T) {
	ids := [][32]byte{{1}, {2}, {3}}
	var engines []*engine
	var pubs [][32]byte
	for range ids {
		a, b, err := keyPair()
		if err != nil {
			t.Fatal(err)
		}
		e, err := makeEngine(a[:], newTun(1280))
		if err != nil {
			t.Fatal(err)
		}
		engines = append(engines, e)
		pubs = append(pubs, b)
	}
	defer func() {
		for _, e := range engines {
			e.Close()
		}
	}()
	for i, e := range engines {
		for j := range engines {
			if i != j {
				if err := e.peer(hex.EncodeToString(ids[j][:]), hex.EncodeToString(pubs[j][:]), []string{"10.77.0.1", "10.77.0.2", "10.77.0.3"}[j], []string{"fd77::1", "fd77::2", "fd77::3"}[j]); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	done := make(chan struct{})
	defer close(done)
	captured := make(chan wirePacket, 256)
	var mislabel atomic.Bool
	for i, e := range engines {
		go func(i int, e *engine) {
			for {
				select {
				case <-done:
					return
				case p := <-e.bind.out:
					if i == 0 && p.peer == ids[1] && len(p.data) > 4 && p.data[0] == 4 {
						select {
						case captured <- p:
						default:
						}
					}
					for j := range ids {
						if p.peer == ids[j] {
							sender := ids[i]
							if i == 0 && j == 1 && len(p.data) > 4 && p.data[0] == 4 && mislabel.Load() {
								sender = ids[2]
							}
							select {
							case engines[j].bind.in <- wirePacket{sender, p.data}:
							case <-done:
								return
							}
						}
					}
				}
			}
		}(i, e)
	}
	packet := make([]byte, 60)
	packet[0] = 0x45
	packet[3] = 60
	packet[8] = 64
	packet[9] = 253
	copy(packet[12:16], []byte{10, 77, 0, 1})
	copy(packet[16:20], []byte{10, 77, 0, 2})
	engines[0].mem.in <- packet
	select {
	case got := <-engines[1].mem.out:
		if !bytes.Equal(got, packet) {
			t.Fatal("legitimate packet changed")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("handshake/transfer failed")
	}
	var encrypted wirePacket
	select {
	case encrypted = <-captured:
	case <-time.After(time.Second):
		t.Fatal("no encrypted data")
	}
	// Same ciphertext replayed on the correct session is rejected by upstream WG.
	engines[1].bind.in <- wirePacket{ids[0], encrypted.data}
	// Ciphertext from A delivered as authenticated C must never enter A's WG device.
	engines[1].bind.in <- wirePacket{ids[2], encrypted.data}
	// Bypass C++ source filtering: real WG AllowedIPs must reject A claiming C's IP.
	forged := append([]byte(nil), packet...)
	forged[15] = 3
	engines[0].mem.in <- forged
	select {
	case <-engines[1].mem.out:
		t.Fatal("replay or spoof accepted")
	case <-time.After(150 * time.Millisecond):
	}
	// A fresh, never-delivered ciphertext under the wrong authenticated outer id must also fail.
	mislabel.Store(true)
	fresh := append([]byte(nil), packet...)
	fresh[40] = 1
	engines[0].mem.in <- fresh
	select {
	case <-engines[1].mem.out:
		t.Fatal("fresh ciphertext accepted under another authenticated PeerId")
	case <-time.After(150 * time.Millisecond):
	}
	mislabel.Store(false)
	engines[1].remove(hex.EncodeToString(pubs[0][:]))
	engines[0].mem.in <- packet
	select {
	case <-engines[1].mem.out:
		t.Fatal("revoked key accepted")
	case <-time.After(150 * time.Millisecond):
	}
	if err := engines[1].peer(hex.EncodeToString(ids[0][:]), hex.EncodeToString(pubs[0][:]), "10.77.0.1", "fd77::1"); err != nil {
		t.Fatal(err)
	}
	// Fresh peer state initiates a new handshake in the opposite direction.
	reply := append([]byte(nil), packet...)
	reply[15] = 2
	reply[19] = 1
	engines[1].mem.in <- reply
	select {
	case <-engines[0].mem.out:
	case <-time.After(6 * time.Second):
		t.Fatal("reconnection failed")
	}
}
