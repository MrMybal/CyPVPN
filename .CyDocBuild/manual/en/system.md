---
id: system
title: Native interfaces and routing
description: Deploy the minimal privileged helper while keeping the application unprivileged.
section: Integration
parent: overview
order: 5
revision: 1
---

## Separate helper {#helper}

Link `CyPVPN::System` and include `<CyPVPN/System.hpp>`. Run `cypvpn_helper` separately with administrative privileges. The application and WireGuard stay unprivileged. Each helper serves one Network and accepts one local client with an explicit process id. The client pins the helper's process id too.

On Windows, use a local named pipe beginning with `\\.\pipe\CyPVPN-`, a same-user access-control list, and the actual client PID. Remote pipe clients are refused. Start the helper as that user's elevated process, from a trusted administrator-controlled installation path:

```text
cypvpn_helper <local-pipe> <client-pid> <absolute-wintun-dll>
```

Obtain the official signed Wintun 0.14.1 amd64 distribution with `go run tools/fetch-wintun.go <destination>`. The downloader verifies the published archive SHA-256; the helper also checks the DLL's exact SHA-256. Preserve its separate binary license. A development build is not a substitute for a trusted installed helper.

On Linux, run the root helper with a Unix socket below `/run/`, in a client-owned mode-0700 directory:

```text
sudo cypvpn_helper <socket-path> <client-pid> <client-uid>
```

Socket permissions and `SO_PEERCRED` authenticate the client; the application requires a root helper with the expected PID. PID arguments are supplied by the application/launcher, not guessed. The helper exposes a versioned bounded packet/configuration protocol, never arbitrary shell commands.

## Connect {#connect}

```cpp
cypvpn::SystemRequest request{config, localPeer, transportDestinationIPs};
auto nic = cypvpn::SystemInterface::connect(endpoint, helperPid, request);
```

The request supplies the private prefixes, local addresses, MTU and actual transport IP destinations. CyTransport does not currently expose those socket addresses, so the host must provide and maintain them, including after reconnecting. Refuse/reconfigure the VPN if a new transport destination falls inside a VPN prefix.

## Routes and cleanup {#routes}

Setup is serialized across helpers to avoid concurrent overlap races. Existing interface names and overlapping non-default system routes are refused. IPv4 prefixes must be RFC1918 /16 through /24, IPv6 must be ULA /64, and MTU is 1280 through 1420. Local addresses are host addresses. Only the two private VPN prefix routes are created; default routes, global DNS and NAT are untouched. Forwarding is disabled on the created interface, and Node also rejects forwarded IP packets.

Linux uses an ephemeral nonpersistent TUN and native rtnetlink operations. Windows uses the unmodified signed Wintun DLL and IP Helper APIs. Failed setup unwinds only objects created by the helper. Closing IPC stops it and closes its interface; do not adopt or delete unrelated adapters. `SystemInterface::error()` exposes asynchronous helper failures. Prefix, MTU or local-address changes require a new interface and a fresh helper.
