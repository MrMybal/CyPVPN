---
id: api
title: Public API
description: Headers, targets, ownership and error contracts for application developers.
section: Reference
parent: overview
order: 6
revision: 1
---

## Targets and headers {#targets}

| Target | Header | Responsibility |
| --- | --- | --- |
| `CyPVPN::Core` | `CyPVPN/CyPVPN.hpp` | Keys, configuration, persistent addresses, packet interfaces and VPN Node |
| `CyPVPN::Transport` | `CyPVPN/Transport.hpp` | CyTransport sessions, fragmentation and reassembly |
| `CyPVPN::CyLink` | `CyPVPN/CyLink.hpp` | Optional pathless Network service |
| `CyPVPN::System` | `CyPVPN/System.hpp` | Unprivileged client of the native helper |
| Dynamic bridge ABI 1 | `CyPVPN/WireGuardABI.h` | Plain C handle and byte-array boundary to Go |

`Id` and `Key` are 32-byte arrays; `hex()` and `unhex()` convert strict lowercase hexadecimal. `Address::parse()` and `Prefix::parse()` validate textual IP/CIDR values. Prefixes must be canonical.

## Core objects {#core}

`Runtime(path)` loads an absolute bridge path and checks ABI 1. The Go runtime module is pinned for the process lifetime; destroying a wrapper does not unmap running Go runtime threads.

`Identity::generate(runtime)` returns random private/public keys. `loadOrCreate(runtime, keyFile)` preserves the identity across restarts and refuses unsafe key files. Destroying an Identity wipes its private-key array.

`Config::validate()` checks Network id, revision, prefixes, MTU and roster uniqueness. `AddressPool(ledger, ipv4, ipv6)` owns an exclusive ledger lock; `allocate(id, key)` preserves stable addresses, and `rotateKey(id, key)` explicitly changes a pin.

`Node(runtime, localId, identity, config, transport, interface)` starts a worker. `update(config)` requires a newer revision and the same Network, prefixes, MTU and local addresses. Revoking the local key/participant stops it. `stop()` joins work and is idempotent. `stats()` returns IP counters, handshake count, transport counters and the last worker error.

## Transport and interfaces {#packets}

`TransportAdapter::authorize(ids)` installs the allowed remote ids. `attach(session)` accepts an already authenticated CyTransport session; `detach(id)` removes its handler/state. Only channel `0xD7` of this dedicated VPN scope is touched. Callbacks copy bounded frames using a try-lock; reassembly happens on the Node worker.

`IInterface::read(packet)` and `write(packet)` are nonblocking packet operations. `MemoryInterface` provides `inject()` and `take()` for the application side. `SystemInterface::connect(endpoint, helperPid, request)` waits for authenticated setup, then uses bounded queues. Its `error()` reports later IPC failures.

## Network service and errors {#service}

`NetworkService` takes Engine, Runtime, Network id, local state directory and interface factory. It exposes `participate()`, `configure()`, `disable()`, `pending()`, `publicKey()`, `active()`, `stats()` and `stop()`. The application supplies administrative approval and ordinary UI policy.

Application-thread operations throw `Error`, whose `code` distinguishes invalid input, unauthorized use, conflict, unsupported transport, congestion, system failure and closed state. Packet queues return `false` on congestion; inspect counters instead of treating enqueue success as delivery acknowledgement. CyTransport itself may drop an accepted datagram and report loss through its metrics.

The C ABI uses serialized per-handle calls. `inject()` returns 0, -2 for a full queue, or -1 for invalid input; `poll()` returns packet length, zero for empty or -1 for invalid input. It never transfers Go pointers to C++.
