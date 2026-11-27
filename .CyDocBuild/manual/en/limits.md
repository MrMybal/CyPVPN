---
id: limits
title: Transport limits
description: MTU, fragmentation budgets, reliable tunnels and unsupported behavior.
section: Reference
parent: overview
order: 7
revision: 1
---

## Scope {#scope}

CyPVPN is an in-development unicast layer-3 VPN. There is no Ethernet, LAN broadcast, multicast-based game discovery, NAT, DNS server or Internet gateway. The initial native implementations target Windows x64 and Linux x64. macOS/Android require platform interface and privilege integration and are not validated here. Windows native driver deployment still needs validation in an isolated Windows x64 environment; compilation and unprivileged engine/integration behavior do not establish driver validation.

## Packet sizes {#mtu}

The default IP MTU is 1280, satisfying IPv6's minimum. WireGuard transport data adds a 16-byte header, a 16-byte authentication tag and padding according to upstream MTU handling. Handshake messages also pass through the same adapter. Ciphertext up to 2048 bytes is supported.

Syncthing advertises 1200 bytes by default. CyLink removes its 17-byte scope header, leaving 1183. CyPVPN's version-1 fragment header uses 24 bytes, leaving 1159 ciphertext bytes in a full fragment on that path. A 1280-byte IP packet therefore needs more than one transport datagram. The adapter rechecks `maxDatagramSize()` for each send, handles changed capacities and refuses fewer than 88 usable bytes. A capacity change during transmission can lose that packet; subsequent traffic uses the updated capacity.

## Bounded state {#budgets}

| Limit | Budget |
| --- | --- |
| IP MTU | 1280–1420 |
| Encrypted WireGuard packet | 2048 bytes |
| Fragments per packet | 32 |
| Incomplete packets per peer | 16 |
| Peer ids per Network | 64, including the local roster entry |
| Reassembly lifetime | 2 seconds |
| Callback input frames | 256 |
| Completed packet ids remembered | 256 per peer |
| Proposed public keys / incoming control streams | 64 each |
| Partial control stream lifetime | 3 seconds |

Malformed lengths, inconsistent fragments, duplicate fragments and congestion are counted. Reordering is supported; incomplete packets expire. There is no custom reliable retransmission protocol for VPN data. WireGuard keeps its own anti-replay checks. Separate contexts per peer have a CPU/memory cost beyond these transport budgets; measure the intended mesh size on the target machine.

## Reliable tunnels {#latency}

Syncthing datagrams travel through its reliable peer connection. Loss or a blocked shared stream can delay subsequent packets and increase latency. They are not independent UDP datagrams, and this library makes no low-latency gaming guarantee for that backend. Accepted datagrams can still be dropped by backend congestion; combine CyPVPN counters with CyTransport link metrics.

For native routing, overlapping VPN prefixes and existing system routes are refused rather than isolated with policy routing. Physical transport destination addresses must be supplied by the host, including reconnection changes. Address allocation uses one persistent authority, not distributed consensus. Native helper installation, signed-driver distribution and privilege launching remain application deployment responsibilities.
