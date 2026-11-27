---
id: standalone
title: Independent library
description: Construct a VPN node without CyLink or a graphical application.
section: Integration
parent: overview
order: 2
revision: 1
---

## Create a node {#node}

Include `<CyPVPN/CyPVPN.hpp>` and link `CyPVPN::Core`. Load the bridge with `Runtime(absoluteBridgePath)`. Create or load a distinct `Identity` for this node and Network using `Identity::loadOrCreate(runtime, keyFile)`.

Build a trusted `Config` with the Network id, increasing revision, private IPv4 prefix, IPv6 ULA prefix and complete participating roster. Every `Peer` binds an authenticated transport id to a WireGuard public key and exact IPv4/IPv6 host addresses. `Config::validate()` rejects collisions, duplicate keys, invalid prefixes and broadcast addresses.

```cpp
cypvpn::Node vpn(runtime, localPeerId, identity, config, transport, interface);
auto counters = vpn.stats();
vpn.update(nextAuthorizedConfig);
vpn.stop();
```

The constructor throws `cypvpn::Error` on invalid authorization or setup failure. `stop()` is idempotent. Node owns its worker and cryptographic state; shared transport and interface objects must remain valid until it stops.

## Provide packets {#interfaces}

`IInterface::read()` takes a locally emitted IP packet; `write()` delivers a decrypted packet to the local application/system. Both return promptly and use bounded queues. `MemoryInterface::inject()` and `take()` are the application side of this boundary. They do not create host routes or make IP addresses available to OS sockets.

For native sockets, use `SystemInterface`. For macOS or Android, provide the platform's authorized virtual-interface implementation; these platforms are not validated here.

## Provide transport {#transport}

Implement `IWireTransport`, or use `TransportAdapter` with authenticated CyTransport sessions. Authorize the roster before attaching sessions. Attachment starts no discovery or physical connections. A session without datagrams or with fewer than 88 usable bytes is unsupported.

Call `update()` with a newer revision. A removed local participant stops the VPN. Prefix, MTU or local-address changes need interface recreation. Peer changes reset cryptographic sessions, so individual IP packets can be lost during transition; TCP provides its normal retransmission behavior.
