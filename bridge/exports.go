// SPDX-License-Identifier: MIT
package main

/*
#include <stdint.h>
*/
import "C"
import (
	"encoding/hex"
	"sync"

	"golang.org/x/crypto/curve25519"
	"unsafe"
)

var handles = struct {
	sync.RWMutex
	next uint64
	m    map[uint64]*engine
}{m: make(map[uint64]*engine)}

func get(h C.uint64_t) *engine { handles.RLock(); defer handles.RUnlock(); return handles.m[uint64(h)] }
func cBytes(p *C.uint8_t, n int) []byte {
	if p == nil {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), n)
}

//export cypvpn_abi_version
func cypvpn_abi_version() C.int { return 1 }

//export cypvpn_keypair
func cypvpn_keypair(priv, pub *C.uint8_t) C.int {
	if priv == nil || pub == nil {
		return -1
	}
	a, b, err := keyPair()
	if err != nil {
		return -1
	}
	copy(cBytes(priv, 32), a[:])
	copy(cBytes(pub, 32), b[:])
	return 0
}

//export cypvpn_public_key
func cypvpn_public_key(priv, pub *C.uint8_t) C.int {
	if priv == nil || pub == nil {
		return -1
	}
	p, e := curve25519.X25519(cBytes(priv, 32), curve25519.Basepoint)
	if e != nil {
		return -1
	}
	copy(cBytes(pub, 32), p)
	return 0
}

//export cypvpn_create
func cypvpn_create(key *C.uint8_t, mtu C.int) C.uint64_t {
	if key == nil || mtu < 1280 || mtu > 1420 {
		return 0
	}
	e, err := makeEngine(cBytes(key, 32), newTun(int(mtu)))
	if err != nil {
		return 0
	}
	handles.Lock()
	defer handles.Unlock()
	handles.next++
	handles.m[handles.next] = e
	return C.uint64_t(handles.next)
}

//export cypvpn_destroy
func cypvpn_destroy(h C.uint64_t) {
	handles.Lock()
	e := handles.m[uint64(h)]
	delete(handles.m, uint64(h))
	handles.Unlock()
	if e != nil {
		e.Close()
	}
}

//export cypvpn_peer
func cypvpn_peer(h C.uint64_t, id, pub, ip4, ip6 *C.char) C.int {
	e := get(h)
	if e == nil || id == nil || pub == nil || ip4 == nil || ip6 == nil {
		return -1
	}
	if e.peer(C.GoString(id), C.GoString(pub), C.GoString(ip4), C.GoString(ip6)) != nil {
		return -1
	}
	return 0
}

//export cypvpn_remove
func cypvpn_remove(h C.uint64_t, pub *C.uint8_t) C.int {
	e := get(h)
	if e == nil || pub == nil {
		return -1
	}
	e.remove(hex.EncodeToString(cBytes(pub, 32)))
	return 0
}

//export cypvpn_inject
func cypvpn_inject(h C.uint64_t, kind C.int, peer, p *C.uint8_t, n C.int) C.int {
	e := get(h)
	if e == nil || p == nil || n <= 0 || n > maxPacket {
		return -1
	}
	v := append([]byte(nil), cBytes(p, int(n))...)
	if kind == 0 {
		if int(n) > e.mem.mtu {
			return -1
		}
		select {
		case e.mem.in <- v:
			return 0
		default:
			return -2
		}
	}
	if peer == nil {
		return -1
	}
	var id [32]byte
	copy(id[:], cBytes(peer, 32))
	select {
	case e.bind.in <- wirePacket{id, v}:
		return 0
	default:
		return -2
	}
}

//export cypvpn_poll
func cypvpn_poll(h C.uint64_t, kind C.int, peer, p *C.uint8_t, capacity C.int) C.int {
	e := get(h)
	if e == nil || p == nil || capacity < maxPacket {
		return -1
	}
	if kind == 0 {
		select {
		case v := <-e.mem.out:
			return C.int(copy(cBytes(p, int(capacity)), v))
		default:
			return 0
		}
	}
	if peer == nil {
		return -1
	}
	select {
	case v := <-e.bind.out:
		copy(cBytes(peer, 32), v.peer[:])
		return C.int(copy(cBytes(p, int(capacity)), v.data))
	default:
		return 0
	}
}

//export cypvpn_handshakes
func cypvpn_handshakes(h C.uint64_t) C.int {
	e := get(h)
	if e == nil {
		return -1
	}
	return C.int(e.handshakes())
}
