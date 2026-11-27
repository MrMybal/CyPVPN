package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestRealWireGuardTCPUDP(t *testing.T) {
	var engines []*engine
	var nets []*netstack.Net
	var pubs [][32]byte
	ids := [][32]byte{{1}, {2}, {3}}
	for i := 0; i < 3; i++ {
		a, b, e := keyPair()
		if e != nil {
			t.Fatal(e)
		}
		pubs = append(pubs, b)
		ips := []netip.Addr{netip.MustParseAddr([]string{"10.77.0.1", "10.77.0.2", "10.77.0.3"}[i]), netip.MustParseAddr([]string{"fd77::1", "fd77::2", "fd77::3"}[i])}
		tun, n, e := netstack.CreateNetTUN(ips, nil, 1280)
		if e != nil {
			t.Fatal(e)
		}
		eng, e := makeEngine(a[:], tun)
		if e != nil {
			t.Fatal(e)
		}
		engines = append(engines, eng)
		nets = append(nets, n)
	}
	defer func() {
		for _, e := range engines {
			e.Close()
		}
	}()
	for i, e := range engines {
		for j := range engines {
			if i == j {
				continue
			}
			if err := e.peer(hex.EncodeToString(ids[j][:]), hex.EncodeToString(pubs[j][:]), []string{"10.77.0.1", "10.77.0.2", "10.77.0.3"}[j], []string{"fd77::1", "fd77::2", "fd77::3"}[j]); err != nil {
				t.Fatal(err)
			}
		}
	}
	done := make(chan struct{})
	defer close(done)
	for i, e := range engines {
		go func(i int, e *engine) {
			for {
				select {
				case <-done:
					return
				case p := <-e.bind.out:
					for j := range ids {
						if p.peer == ids[j] {
							select {
							case engines[j].bind.in <- wirePacket{ids[i], p.data}:
							case <-done:
								return
							}
						}
					}
				}
			}
		}(i, e)
	}
	for _, ip := range []string{"10.77.0.2", "fd77::2", "10.77.0.3", "fd77::3"} {
		dst := 1
		if ip == "10.77.0.3" || ip == "fd77::3" {
			dst = 2
		}
		t.Run("tcp/"+ip, func(t *testing.T) {
			ln, e := nets[dst].ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 9999))
			if e != nil {
				t.Fatal(e)
			}
			defer ln.Close()
			go func() {
				c, e := ln.Accept()
				if e == nil {
					defer c.Close()
					io.Copy(c, c)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			c, e := nets[0].DialContextTCPAddrPort(ctx, netip.AddrPortFrom(netip.MustParseAddr(ip), 9999))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(8 * time.Second))
			msg := bytes.Repeat([]byte("real WireGuard TCP "), 1000)
			go c.Write(msg)
			out := make([]byte, len(msg))
			if _, e = io.ReadFull(c, out); e != nil || !bytes.Equal(out, msg) {
				t.Fatalf("TCP: %v", e)
			}
		})
		t.Run("udp/"+ip, func(t *testing.T) {
			s, e := nets[dst].ListenUDPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 9998))
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			go func() {
				p := make([]byte, 2048)
				n, a, e := s.ReadFrom(p)
				if e == nil {
					s.WriteTo(p[:n], a)
				}
			}()
			c, e := nets[0].DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(netip.MustParseAddr(ip), 9998))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			msg := []byte("real WireGuard UDP")
			c.Write(msg)
			out := make([]byte, 128)
			n, e := c.Read(out)
			if e != nil || !bytes.Equal(msg, out[:n]) {
				t.Fatalf("UDP: %v", e)
			}
		})
	}
	// A real userspace TCP/IP stack exercises both families without changing host routes.
	_ = net.IPv4len
}
