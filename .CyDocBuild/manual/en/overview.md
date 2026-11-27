---
id: overview
title: CyPVPN
description: Private IPv4 and IPv6 communication over existing authenticated peer sessions.
section: Guides
order: 0
revision: 1
---

## Private IP Networks {#purpose}

CyPVPN 0.1.0 is an in-development, headless C++20 library. An application can activate an independent layer-3 VPN for each group of authorized participants. Each VPN has a stable address roster, a distinct random local WireGuard identity and its own virtual interface.

With a native interface, ordinary TCP and UDP sockets communicate using these private addresses. The bounded memory interface provides the same packet boundary for applications and unprivileged tests without changing system routes.

## Packet path {#path}

Local IP packet → virtual interface → upstream WireGuard → encrypted WireGuard packet → authenticated peer transport → remote WireGuard → remote virtual interface.

The optional CyLink service obtains the transport from `Engine::scopedTransport(networkId, "cypvpn-v1")`. Several Networks can share physical CyLink sessions while keeping separate cryptographic devices, memberships, addresses and resource scopes. No extra Internet connection or discovery service is added.

## Start here {#start}

- [Compile and run an example](doc:quickstart#build).
- [Use the independent library](doc:standalone#node).
- [Attach to CyLink Networks](doc:cylink#service).
- [Deploy native interfaces](doc:system#helper).
- [Understand authorization and keys](doc:security#identity).
- [Read the public API](doc:api#targets) and [limits](doc:limits#scope).

The library carries unicast IPv4/IPv6. It does not implement Ethernet frames, broadcast LAN, automatic game discovery, NAT or an Internet gateway. The CyPVPN code is MIT; upstream dependencies retain their own licenses.
