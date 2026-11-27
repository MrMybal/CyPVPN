# CyPVPN 0.1.0 — IN DEVELOPMENT

Development source version. No binary release or production maturity is claimed.

The implementation provides a C++20 Core, an ABI 1 Go bridge to upstream WireGuard,
a bounded fragmenting CyTransport adapter, a pathless CyLink Network service,
and separate Windows Wintun / Linux TUN helper implementations.

This is layer-3 unicast IP networking. Ethernet frames, LAN broadcast, game discovery,
NAT, Internet gateway mode, global DNS configuration and inter-Network forwarding are not provided.
macOS and Android have abstraction points but are not validated targets.

Native Linux IPv4/IPv6 TCP and UDP sockets are validated. Windows engine and CyLink/Syncthing
integration tests pass; native Wintun creation, routing and privileged IPC still need validation
in an isolated Windows x64 environment. Report problems through the
[issue tracker](https://github.com/MrMybal/CyPVPN/issues); no confirmed-issue inventory is published yet.

Administration uses an explicit trusted roster. Public-key announcements are suggestions
bound to the authenticated sender; they do not authorize themselves. Automatic allocation
is a single-administrator persistent ledger with 64 retained leases. Prefix, MTU or local
address changes restart the interface; peer changes reset cryptographic sessions.

Native helper deployment requires an administrator and a trusted binary location.
The current CyTransport contract does not expose physical socket destinations; the host
must supply and maintain those destinations for routing conflict checks.
Syncthing datagrams share its reliable connection and can suffer head-of-line blocking.
