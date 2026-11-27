---
id: standalone
title: Bibliothèque indépendante
description: Construire un nœud VPN sans CyLink ni application graphique.
section: Intégration
parent: overview
order: 2
sourceRevision: 1
---

## Créer un nœud {#node}

Incluez `<CyPVPN/CyPVPN.hpp>` et liez `CyPVPN::Core`. Chargez le pont par `Runtime(absoluteBridgePath)`. Créez ou chargez une `Identity` distincte pour ce nœud et ce Network avec `Identity::loadOrCreate(runtime, keyFile)`.

Construisez une `Config` autorisée contenant l’identifiant du Network, une révision croissante, un préfixe IPv4 privé, un préfixe IPv6 ULA et la liste complète des participants. Chaque `Peer` lie un identifiant de transport authentifié à une clé publique WireGuard et à des adresses hôtes IPv4/IPv6 exactes. `Config::validate()` refuse les collisions, clés dupliquées, préfixes invalides et adresses de broadcast.

```cpp
cypvpn::Node vpn(runtime, localPeerId, identity, config, transport, interface);
auto counters = vpn.stats();
vpn.update(nextAuthorizedConfig);
vpn.stop();
```

Le constructeur lève `cypvpn::Error` si l’autorisation est invalide ou si l’initialisation échoue. `stop()` est idempotent. Node possède son worker et son état cryptographique ; les objets partagés de transport et d’interface doivent rester valides jusqu’à son arrêt.

## Fournir les paquets {#interfaces}

`IInterface::read()` récupère un paquet IP émis localement ; `write()` remet un paquet déchiffré à l’application ou au système local. Ces méthodes reviennent rapidement et utilisent des files bornées. `MemoryInterface::inject()` et `take()` constituent le côté applicatif de cette frontière. Elles ne créent aucune route système et ne rendent pas les IP disponibles aux sockets du système.

Pour les sockets natifs, utilisez `SystemInterface`. Pour macOS ou Android, fournissez l’implémentation d’interface virtuelle autorisée de la plateforme ; ces plateformes ne sont pas validées ici.

## Fournir le transport {#transport}

Implémentez `IWireTransport`, ou utilisez `TransportAdapter` avec des sessions CyTransport authentifiées. Autorisez la liste avant d’attacher les sessions. L’attachement ne lance ni découverte ni connexion physique. Une session sans datagrammes, ou proposant moins de 88 octets utiles, n’est pas prise en charge.

Appelez `update()` avec une révision supérieure. Le retrait du participant local arrête le VPN. Les changements de préfixes, de MTU ou d’adresse locale exigent de recréer l’interface. Les changements de pairs réinitialisent les sessions cryptographiques : des paquets IP peuvent être perdus pendant la transition ; TCP conserve son comportement habituel de retransmission.
