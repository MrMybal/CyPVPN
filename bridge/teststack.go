//go:build cypvpn_teststack

// This file is linked only into the separate system-test bridge, never the runtime bridge.
package main

/*
#include <stdint.h>
*/
import "C"
import (
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"io"
	"net/netip"
	"sync"
)

type testStack struct {
	t       tun.Device
	in, out chan []byte
	done    chan struct{}
}

var stacks = struct {
	sync.Mutex
	next uint64
	m    map[uint64]*testStack
}{m: make(map[uint64]*testStack)}

//export cypvpn_teststack_create
func cypvpn_teststack_create(ip4, ip6 *C.char) C.uint64_t {
	a, e := netip.ParseAddr(C.GoString(ip4))
	if e != nil {
		return 0
	}
	b, e := netip.ParseAddr(C.GoString(ip6))
	if e != nil {
		return 0
	}
	t, n, e := netstack.CreateNetTUN([]netip.Addr{a, b}, nil, 1280)
	if e != nil {
		return 0
	}
	s := &testStack{t, make(chan []byte, 256), make(chan []byte, 256), make(chan struct{})}
	for _, a := range []netip.Addr{a, b} {
		ln, e := n.ListenTCPAddrPort(netip.AddrPortFrom(a, 9999))
		if e != nil {
			t.Close()
			return 0
		}
		go func() {
			for {
				c, e := ln.Accept()
				if e != nil {
					return
				}
				go func() { defer c.Close(); io.Copy(c, c) }()
			}
		}()
		u, e := n.ListenUDPAddrPort(netip.AddrPortFrom(a, 9998))
		if e != nil {
			t.Close()
			return 0
		}
		go func() {
			p := make([]byte, 2048)
			for {
				n, a, e := u.ReadFrom(p)
				if e != nil {
					return
				}
				u.WriteTo(p[:n], a)
			}
		}()
	}
	go func() {
		buf := [][]byte{make([]byte, 2048)}
		sizes := []int{0}
		for {
			_, e := t.Read(buf, sizes, 0)
			if e != nil {
				return
			}
			select {
			case s.out <- append([]byte(nil), buf[0][:sizes[0]]...):
			case <-s.done:
				return
			}
		}
	}()
	go func() {
		for {
			select {
			case <-s.done:
				return
			case p := <-s.in:
				t.Write([][]byte{p}, 0)
			}
		}
	}()
	stacks.Lock()
	defer stacks.Unlock()
	stacks.next++
	stacks.m[stacks.next] = s
	return C.uint64_t(stacks.next)
}

//export cypvpn_teststack_close
func cypvpn_teststack_close(h C.uint64_t) {
	stacks.Lock()
	s := stacks.m[uint64(h)]
	delete(stacks.m, uint64(h))
	stacks.Unlock()
	if s != nil {
		close(s.done)
		s.t.Close()
	}
}

//export cypvpn_teststack_inject
func cypvpn_teststack_inject(h C.uint64_t, p *C.uint8_t, n C.int) C.int {
	stacks.Lock()
	s := stacks.m[uint64(h)]
	stacks.Unlock()
	if s == nil || p == nil || n < 1 || n > 1280 {
		return -1
	}
	select {
	case s.in <- append([]byte(nil), cBytes(p, int(n))...):
		return 0
	default:
		return -2
	}
}

//export cypvpn_teststack_poll
func cypvpn_teststack_poll(h C.uint64_t, p *C.uint8_t) C.int {
	stacks.Lock()
	s := stacks.m[uint64(h)]
	stacks.Unlock()
	if s == nil || p == nil {
		return -1
	}
	select {
	case b := <-s.out:
		return C.int(copy(cBytes(p, 2048), b))
	default:
		return 0
	}
}
