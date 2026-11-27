---
id: quickstart
title: Build and run
description: Prepare verified dependencies and run the headless examples.
section: Guides
parent: overview
order: 1
revision: 1
---

## Build {#build}

Install CMake 3.24+, a C++20 compiler, Go 1.23.1+ and a C compiler compatible with cgo. Put CyTransport and CyLink beside CyPVPN, or use their installed CMake packages. The Core can be built without either adapter.

Dependency preparation is an explicit network operation:

```sh
go -C bridge mod download
go -C bridge mod verify
go -C bridge mod vendor
cmake -S . -B build/dev -G Ninja -DCYPVPN_GO=/absolute/path/to/go
cmake --build build/dev --parallel 6
ctest --test-dir build/dev --output-on-failure
```

The module version and checksums are locked in `bridge/go.mod` and `bridge/go.sum`. Configuration downloads nothing. Bridge compilation uses vendored sources with `GOPROXY=off`, `GOSUMDB=off` and `GOTOOLCHAIN=local`.

On Windows, run `tools/prepare.ps1`, then `tools/build.ps1`. Supply `-Go`, `-CC`, `-CXX` and `-CMake` when the tools are not on PATH or in the neighboring CyLink development checkout. The C compiler for cgo may differ from the C++ compiler. Keep the LLVM-MinGW runtime DLL directory on the process PATH when using that toolchain.

## Run examples {#examples}

```sh
build/dev/examples/cypvpn_standalone "$PWD/build/dev/bridge/libcypvpn-wireguard.so"
build/dev/examples/cypvpn_cylink "$PWD/build/dev/bridge/libcypvpn-wireguard.so" "$PWD/build/example-state"
```

Windows uses `.exe` and `cypvpn-wireguard.dll`. These examples use an in-memory transport and interface, but the real upstream WireGuard engine. The CyLink example also performs an actual Engine invitation/join and persists VPN keys and address leases.

## Install {#install}

Use `cmake --install build/dev --prefix /your/application/dependencies`. The exported package provides `CyPVPN::Core` and optional `System`, `Transport` and `CyLink` components. Distribute the bridge and complete dependency notices. Wintun is a separate explicit download; native interfaces require the [privileged helper](doc:system#helper).
