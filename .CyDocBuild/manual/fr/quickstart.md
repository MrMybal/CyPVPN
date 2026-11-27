---
id: quickstart
title: Compiler et démarrer
description: Préparer les dépendances vérifiées et lancer les exemples headless.
section: Guides
parent: overview
order: 1
sourceRevision: 1
---

## Compiler {#build}

Installez CMake 3.24+, un compilateur C++20, Go 1.23.1+ et un compilateur C compatible avec cgo. Placez CyTransport et CyLink à côté de CyPVPN, ou utilisez leurs paquets CMake installés. Le cœur peut être compilé sans ces adaptateurs.

La préparation des dépendances est une opération réseau explicite :

```sh
go -C bridge mod download
go -C bridge mod verify
go -C bridge mod vendor
cmake -S . -B build/dev -G Ninja -DCYPVPN_GO=/absolute/path/to/go
cmake --build build/dev --parallel 6
ctest --test-dir build/dev --output-on-failure
```

Les versions et empreintes des modules sont figées dans `bridge/go.mod` et `bridge/go.sum`. La configuration ne télécharge rien. La compilation du pont utilise les sources vendor avec `GOPROXY=off`, `GOSUMDB=off` et `GOTOOLCHAIN=local`.

Sous Windows, exécutez `tools/prepare.ps1`, puis `tools/build.ps1`. Précisez `-Go`, `-CC`, `-CXX` et `-CMake` si les outils ne figurent ni dans le PATH ni dans le dépôt de développement CyLink voisin. Le compilateur C pour cgo peut différer du compilateur C++. Avec LLVM-MinGW, gardez le dossier de ses DLL runtime dans le PATH du processus.

## Lancer les exemples {#examples}

```sh
build/dev/examples/cypvpn_standalone "$PWD/build/dev/bridge/libcypvpn-wireguard.so"
build/dev/examples/cypvpn_cylink "$PWD/build/dev/bridge/libcypvpn-wireguard.so" "$PWD/build/example-state"
```

Windows utilise `.exe` et `cypvpn-wireguard.dll`. Ces exemples emploient un transport et une interface en mémoire, mais le véritable moteur WireGuard amont. L’exemple CyLink effectue aussi une invitation et une jonction réelles avec Engine, puis persiste les clés VPN et les baux d’adresses.

## Installer {#install}

Utilisez `cmake --install build/dev --prefix /your/application/dependencies`. Le paquet exporté fournit `CyPVPN::Core` et les composants optionnels `System`, `Transport` et `CyLink`. Distribuez le pont et les notices complètes des dépendances. Wintun fait l’objet d’un téléchargement explicite séparé ; les interfaces natives nécessitent le [helper privilégié](doc:system#helper).
