/* SPDX-License-Identifier: MIT
 * Dynamic bridge ABI 1. All operations on a handle must be serialized with destroy.
 * Arrays naming keys/PeerIds contain exactly 32 bytes. No C++ types cross this ABI.
 */
#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
int cypvpn_abi_version(void);
int cypvpn_keypair(uint8_t *private_key, uint8_t *public_key);
int cypvpn_public_key(uint8_t *private_key, uint8_t *public_key);
uint64_t cypvpn_create(uint8_t *private_key, int mtu);
void cypvpn_destroy(uint64_t handle);
/* id/key: lowercase hex, ip4/ip6: exact host addresses; all strings NUL-terminated. */
int cypvpn_peer(uint64_t handle, const char *peer_id, const char *public_key,
                const char *ipv4, const char *ipv6);
int cypvpn_remove(uint64_t handle, uint8_t *public_key);
/* kind: 0=IP, 1=WireGuard. peer is required only for kind 1.
 * inject: 0=queued, -2=bounded queue full, -1=invalid input/handle.
 * poll: length, 0=empty, -1=invalid input; output capacity must be >=2048.
 */
int cypvpn_inject(uint64_t handle, int kind, uint8_t *peer, uint8_t *data, int length);
int cypvpn_poll(uint64_t handle, int kind, uint8_t *peer, uint8_t *data, int capacity);
int cypvpn_handshakes(uint64_t handle);
#ifdef __cplusplus
}
#endif
