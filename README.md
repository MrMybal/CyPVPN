<table width="100%"><tr>
<td width="300" align="left" valign="top"><a href="Documentation/Documentation.html#/en/overview">Manual</a><br><a href="https://github.com/MrMybal/CyPVPN">Repository</a><br>English · <a href="README.fr.md">Français</a></td>
<td width="400" align="center" valign="middle"><strong>CyPVPN</strong></td>
<td width="300" align="right" valign="top"><a href="LICENSE">MIT — CyPVPN code</a><br><a href="VERSION.md">0.1.0</a><br><strong>IN DEVELOPMENT</strong><br>C++20 · Windows x64 / Linux x64</td>
</tr></table>

# CyPVPN

Headless layer-3 VPN library for private IP communication between authorized members of independent Networks. The actual WireGuard engine encrypts packets, and the CyTransport adapter carries them over existing peer sessions. The optional CyLink service uses `Engine::scopedTransport(networkId, "cypvpn-v1")`.

Development source version: see [version notes and limitations](VERSION.md). There is no binary release or production maturity claim. Native Linux sockets are validated; Windows engine and integration tests pass, while native Wintun setup still needs isolated Windows validation. macOS and Android have abstraction points but are not validated targets.

Each Network has its own random local key, authorized public roster, prefixes and virtual interface. Participation is a local choice; owners/admins control the VPN configuration. Excluding a member revokes its Network scope and WireGuard peer without stopping other Networks. `ReadOnly` is not automatically converted into an IP firewall rule.

`CyPVPN::Core` has no CyLink, Syncthing or UI dependency. `CyPVPN::Transport`, `CyPVPN::CyLink` and `CyPVPN::System` are separate optional targets. The Network service uses a pathless `vpn.wireguard` resource; it does not change the existing folder or Git plugin lifecycle.

IPv4 and IPv6 unicast are supported. Ethernet, LAN broadcast, automatic game discovery, NAT, Internet gateway mode and forwarding between Networks are not provided. Global DNS and the default Internet route are not changed.

---

## Build and start

Requirements: CMake 3.24+, C++20, Go 1.23.1+, and a C compiler for cgo. Enabling adapters requires neighboring CyTransport/CyLink checkouts or installed packages. Windows cgo needs a compatible MinGW C compiler, independently of the C++ compiler.

```sh
git clone https://github.com/MrMybal/CyPVPN.git
cd CyPVPN
```

The complete interactive manual is included in the checkout: open `Documentation/Documentation.html` locally. GitHub displays the HTML source rather than running the reader. See [the issue tracker](https://github.com/MrMybal/CyPVPN/issues) to report problems.

Prepare the pinned Go modules explicitly, then build offline:

```sh
go -C bridge mod download
go -C bridge mod verify
go -C bridge mod vendor
cmake -S . -B build/dev -G Ninja -DCYPVPN_GO=/absolute/path/to/go
cmake --build build/dev --parallel 6
ctest --test-dir build/dev --output-on-failure
```

Windows scripts can locate the existing development toolchains in the neighboring CyLink checkout:

```powershell
./tools/prepare.ps1
./tools/build.ps1
```

The build script accepts `-Go`, `-CC`, `-CXX`, `-CMake`, `-Build` and `-Regression`. CMake configuration never downloads dependencies; Go builds use the prepared vendor directory with network access disabled.

```sh
build/dev/examples/cypvpn_standalone "$PWD/build/dev/bridge/libcypvpn-wireguard.so"
build/dev/examples/cypvpn_cylink "$PWD/build/dev/bridge/libcypvpn-wireguard.so" "$PWD/build/example-state"
```

On Windows use `.exe` and `cypvpn-wireguard.dll`. With LLVM-MinGW, its `bin` directory must be on the process PATH; the script sets it. Both examples use a bounded memory interface and real WireGuard. The CyLink example creates Engines, redeems an invitation, persists keys and collision-checked leases, and transfers IPv6 through the scoped transport. Native OS sockets use the [separate interface helper](Documentation/Documentation.html#/en/system).

<details><summary>Independent Core and installation</summary>

```sh
cmake -S . -B build/core -DCYPVPN_WITH_CYLINK=OFF -DCYPVPN_WITH_TRANSPORT=OFF -DCYPVPN_BUILD_TESTS=OFF -DCYPVPN_BUILD_EXAMPLES=OFF -DCYPVPN_GO=/absolute/path/to/go
cmake --build build/core
cmake --install build/core --prefix /your/application/dependencies
```

```cmake
find_package(CyPVPN 0.1 CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE CyPVPN::Core)
# Optional installed components: System, Transport, CyLink.
```

Load the Go bridge from an absolute trusted path. Keep `Runtime` alive while using Network services. Each `Node` receives its authenticated transport, interface and trusted admin configuration. It does not start physical connections or discovery.
</details>

## Security and limits

Public-key announcements are bound to the authenticated sender and exact Network, and require admin approval. Private keys remain local with private permissions. The persistent allocator locks its ledger, detects collisions and retains retired leases. Changing a pinned key requires explicit rotation.

The adapter reserves channel `0xD7` inside the dedicated resource scope. A 24-byte header fragments ciphertext up to 2048 bytes into at most 32 fragments. Reassembly is bounded to 16 packets per peer, 64 peers per Network and two seconds. Callback queues hold at most 256 frames. Counters expose losses, congestion and malformed traffic; a transport without datagrams is rejected explicitly.

Syncthing's default 1200-byte datagram leaves 1183 bytes after CyLink's 17-byte scope header. Ciphertext fragmentation accounts for WireGuard headers, tag and padding while keeping an IP MTU of 1280. These Syncthing datagrams share its reliable connection and can suffer head-of-line blocking; they are not an independent UDP path.

The native helper accepts one authenticated local client and a strict interface configuration. It refuses overlapping routes and existing interfaces, adds only private VPN routes and cleans up its own ephemeral interface. The host must supply actual transport destination IPs for recursion checks: the current CyTransport contract does not expose them. Deploy privileged helper binaries and the Windows driver in a trusted directory.

---

## License

CyPVPN code is [MIT](LICENSE). Dependencies retain their licenses; [complete notices and exact versions](THIRD_PARTY_NOTICES.md) accompany the project.

| Library · source | License · text | Use / scope |
| --- | --- | --- |
| [wireguard-go](https://git.zx2c4.com/wireguard-go/) | [MIT](notices/wireguard-go.txt) | Production protocol engine |
| [Go and x libraries](https://go.dev/) | [BSD-3-Clause](notices/go.txt), component texts in `notices/` | Runtime, crypto and OS support |
| [Wintun](https://www.wintun.net/) | [Prebuilt Binaries License](notices/wintun-binaries.txt), Go wrapper [MIT](notices/wintun-go.txt) | Optional official signed Windows driver |
| [CyTransport](https://github.com/MrMybal/CyTransport), [CyLink](https://github.com/MrMybal/CyLink) | [MIT](notices/CyTransport.txt), [MIT](notices/CyLink.txt) | Optional adapters |
| [gVisor](https://gvisor.dev/), [google/btree](https://github.com/google/btree) | [Apache-2.0](notices/gvisor.txt), [Apache-2.0](notices/google-btree.txt) | Tests only, absent from production bridge |
| [CyDoc](https://github.com/MrMybal/CyDoc) | [MIT](notices/CyDoc.txt) | Documentation generation and reader |

## References

[English manual](Documentation/Documentation.html#/en/overview) · [French manual](Documentation/Documentation.html#/fr/overview) · [Public C++ API](include/CyPVPN/CyPVPN.hpp) · [WireGuard](https://www.wireguard.com/) · [CyLink](https://github.com/MrMybal/CyLink) · [CyTransport](https://github.com/MrMybal/CyTransport)
