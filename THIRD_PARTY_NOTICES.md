# Third-party components

CyPVPN's own C++ and Go bridge code is MIT. Dependencies retain their own licenses.
Complete license texts are in `notices/`; this index does not replace them.

| Component · source | Version / license | Use |
| --- | --- | --- |
| [wireguard-go](https://git.zx2c4.com/wireguard-go/) | `v0.0.0-20261024220952-b3bc704ef0ee`, MIT ([text](notices/wireguard-go.txt)) | Unmodified upstream protocol, cryptography, handshake and anti-replay; Go shared bridge |
| [Go](https://go.dev/) | Local build toolchain; BSD-3-Clause ([text](notices/go.txt)) | Compiler and linked Go runtime; development here uses 1.27.4 |
| [golang.org/x/crypto](https://go.googlesource.com/crypto/) | v0.37.0, BSD-3-Clause ([text](notices/go-x-crypto.txt)) | WireGuard cryptographic dependency |
| [golang.org/x/net](https://go.googlesource.com/net/) | v0.39.0, BSD-3-Clause ([text](notices/go-x-net.txt)) | Upstream networking code; netstack tests |
| [golang.org/x/sys](https://go.googlesource.com/sys/) | v0.32.0, BSD-3-Clause ([text](notices/go-x-sys.txt)) | Upstream OS abstractions |
| [golang.zx2c4.com/wintun](https://git.zx2c4.com/wintun-go/) | `v0.0.0-20230126152724-0fa3db229ce2`, MIT ([text](notices/wintun-go.txt)) | Go wrapper dependency of upstream Windows tun package; distinct from the driver license |
| [Wintun signed binaries](https://www.wintun.net/) | 0.14.1 amd64, Prebuilt Binaries License ([complete terms](notices/wintun-binaries.txt)) | Optional Windows helper, through the documented API only. Redistribution is permitted alongside software using the permitted API, subject to these terms. The DLL is unchanged and its SHA-256 is checked. Wintun source is GPL-2.0; the prebuilt DLL has its separate terms. |
| [gVisor](https://gvisor.dev/) | `v0.0.0-20250503011706-39ed1f5ac29c`, Apache-2.0 ([text](notices/gvisor.txt)) | **Tests only**, userspace TCP/IP stack; absent from the production bridge |
| [google/btree](https://github.com/google/btree) | v1.1.2, Apache-2.0 ([text](notices/google-btree.txt)) | gVisor test dependency |
| [golang.org/x/time](https://go.googlesource.com/time/) | v0.7.0, BSD-3-Clause ([text](notices/go-x-time.txt)) | Test dependency |
| [CyTransport](https://github.com/MrMybal/CyTransport) | Local checkout / installed package, MIT ([text](notices/CyTransport.txt)) | Optional transport contract and example/test Loopback backend |
| [CyLink](https://github.com/MrMybal/CyLink) | Local checkout / installed package, MIT ([text](notices/CyLink.txt)) | Optional Network service; not a dependency of Core |
| [CyDoc](https://github.com/MrMybal/CyDoc) | 0.1.0, MIT ([text](notices/CyDoc.txt)) | Documentation generator and distributed reader |

The optional CyLink Syncthing backend is supplied by CyLink, not by CyPVPN.
Its fork is [CyLink-Synchting](https://github.com/MrMybal/CyLink-Synchting), branch `cylink`,
and is currently private. Syncthing is MPL-2.0: distributing its binaries requires compliance
with that license, including availability of the corresponding covered source. CyPVPN does
not distribute Syncthing binaries or change the repository's visibility.

Go module versions and cryptographic checksums are pinned in `bridge/go.mod` and `bridge/go.sum`.
Dependency preparation is explicit; CMake configuration and builds never fetch modules.

Official Wintun archive SHA-256:
`07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`.
Unmodified amd64 DLL SHA-256:
`e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`.
Ship `notices/wintun-binaries.txt` alongside the DLL when distributing it.
