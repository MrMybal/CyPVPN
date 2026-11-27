---
id: cylink
title: CyLink Networks
description: Separate local participation from administrative VPN configuration.
section: Integration
parent: overview
order: 3
revision: 1
---

## Attach the service {#service}

Link `CyPVPN::CyLink` and include `<CyPVPN/CyLink.hpp>`. Construct one `NetworkService` for each Network on this node. Pass the existing Engine, Runtime, Network id, a private local state directory and an interface factory. Keep Engine and Runtime alive until the service stops.

The service obtains `Engine::scopedTransport(networkId, vpnResourceId)`, where `vpnResourceId` is `cypvpn-v1`. It reuses the Engine's physical peer sessions. It never calls a new backend connect/listen routine, opens an independent WireGuard UDP socket, or installs discovery.

## Authorize and participate {#participation}

`participate(true)` records local consent. `participate(false)` stops the local interface and VPN while preserving other services. Consent is independent of Owner/Admin/Member/ReadOnly roles. The service's `publicKey()` is safe to announce; its private key is never synchronized.

Owners/admins call `configure(config)` with an explicit roster containing only current members. A reliable `cypvpn.control/1` stream carries a 36-byte versioned self-announcement. `pending()` exposes proposed keys bound to authenticated senders. An application must approve these keys before adding them to its administrative roster. A peer cannot announce an address or replace another peer's key through this protocol.

`disable()` removes the VPN configuration for all participants and requires administrative permission. A member exclusion is enforced by CyLink's scope revocation, local membership filtering and WireGuard peer removal. The owner also removes excluded participants from the persistent VPN roster.

## Pathless resources {#resources}

Administrative public configuration is a `vpn.wireguard` resource with an empty `localPath`. `NetworkService` is explicitly responsible for its lifecycle; it is not an `IShareProvider` instance and never invents a directory. Existing `folder.raw` and `git.p2p` behavior is unchanged. No CyLink source modification is required.

Use `active()` and `stats()` for local state, errors and counters. Member/public-key/address information remains available in the resource configuration. Configuration transitions may reset this Network's handshakes; they do not reset other Network services.
