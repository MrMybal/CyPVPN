---
id: security
title: Identity and authorization
description: Keep private keys local and approve exact peer-to-key-to-address bindings.
section: Security
parent: overview
order: 4
revision: 1
---

## Identity {#identity}

Create a random WireGuard private key independently for every node and Network. `Identity::generate()` uses the Go cryptographic random source and upstream X25519 support. Network ids, invitations and PeerIds are public identifiers, never private-key seeds.

`Identity::loadOrCreate()` uses exclusive file creation and private file permissions. Linux rejects symlinks, another owner and group/other access. Windows checks the owner and access-control list and refuses reparse points. A malformed or partially written key file fails closed instead of silently replacing the identity. Keep the containing state directory private and back up keys securely.

Each authorized transport peer enters a separate upstream WireGuard context containing only its pinned public key. These contexts share one Network identity and virtual interface. This makes the authenticated outer PeerId select the cryptographic peer before WireGuard processes a packet, without modifying its handshake or cryptography. Source addresses are exact host AllowedIPs; the local packet boundary also refuses another member's source address and any forwarding destination.

## Stable addresses {#addresses}

`AddressPool` is a persistent, collision-checked allocator for a single administrative authority. Its ledger has an exclusive OS lock. The prefixes are part of the header; changing them cannot silently reinterpret existing leases. Up to 64 leases are retained, including retired participants, so an old address cannot be reassigned accidentally. The journal is bounded to 1 MiB and refuses damaged or torn records.

`allocate(peer, key)` returns an existing exact binding or allocates a free IPv4/IPv6 pair. It rejects key substitution; `rotateKey()` is an explicit administrative operation. Publish the resulting roster through the trusted Network configuration. Multiple independent administrative ledgers are not a distributed consensus protocol; use one allocation authority and coordinate admin changes.

## Revocation {#revocation}

CyLink membership revocation closes the excluded peer's scoped sessions. The service removes its peer and reassembly state, prunes pending announcements and stops the local VPN when this node loses membership or consent. The owner persists removal from the VPN roster. Other Networks use independent scopes and keys.

WireGuard supplies handshake authentication, encryption and anti-replay. CyPVPN does not implement replacements for those mechanisms. Protect the application, its administrative roster, local state and privileged helper installation; this library does not defend against a compromised local administrator.
