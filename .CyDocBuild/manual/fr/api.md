---
id: api
title: API publique
description: En-têtes, cibles, durée de vie et contrats d’erreur pour les développeurs.
section: Référence
parent: overview
order: 6
sourceRevision: 1
---

## Cibles et en-têtes {#targets}

| Cible | En-tête | Responsabilité |
| --- | --- | --- |
| `CyPVPN::Core` | `CyPVPN/CyPVPN.hpp` | Clés, configuration, adresses persistantes, interfaces de paquets et Node VPN |
| `CyPVPN::Transport` | `CyPVPN/Transport.hpp` | Sessions CyTransport, fragmentation et réassemblage |
| `CyPVPN::CyLink` | `CyPVPN/CyLink.hpp` | Service de Network sans chemin, optionnel |
| `CyPVPN::System` | `CyPVPN/System.hpp` | Client sans privilèges du helper natif |
| Pont dynamique ABI 1 | `CyPVPN/WireGuardABI.h` | Frontière C de handles et tableaux d’octets vers Go |

`Id` et `Key` sont des tableaux de 32 octets ; `hex()` et `unhex()` convertissent l’hexadécimal minuscule strict. `Address::parse()` et `Prefix::parse()` valident les valeurs IP/CIDR textuelles. Les préfixes doivent être canoniques.

## Objets du cœur {#core}

`Runtime(path)` charge un chemin absolu vers le pont et vérifie l’ABI 1. Le module du runtime Go reste chargé pendant la vie du processus ; détruire un wrapper ne décharge pas ses threads actifs.

`Identity::generate(runtime)` renvoie des clés privée/publique aléatoires. `loadOrCreate(runtime, keyFile)` préserve l’identité après redémarrage et refuse les fichiers de clés non sûrs. La destruction d’Identity efface son tableau de clé privée.

`Config::validate()` contrôle l’identifiant de Network, la révision, les préfixes, le MTU et l’unicité de la liste. `AddressPool(ledger, ipv4, ipv6)` détient un verrou exclusif du journal ; `allocate(id, key)` préserve les adresses stables, et `rotateKey(id, key)` change explicitement une clé liée.

`Node(runtime, localId, identity, config, transport, interface)` démarre un worker. `update(config)` exige une révision supérieure, le même Network, les mêmes préfixes, MTU et adresses locales. Révoquer le participant local ou sa clé l’arrête. `stop()` attend la fin du travail et est idempotent. `stats()` renvoie les compteurs IP, le nombre de handshakes, les compteurs de transport et la dernière erreur du worker.

## Transport et interfaces {#packets}

`TransportAdapter::authorize(ids)` installe les identifiants distants autorisés. `attach(session)` accepte une session CyTransport déjà authentifiée ; `detach(id)` retire son handler et son état. Seul le canal `0xD7` de ce scope VPN dédié est utilisé. Les callbacks copient des trames bornées avec un try-lock ; le réassemblage s’effectue dans le worker Node.

`IInterface::read(packet)` et `write(packet)` sont des opérations non bloquantes par paquet. `MemoryInterface` fournit `inject()` et `take()` du côté applicatif. `SystemInterface::connect(endpoint, helperPid, request)` attend l’initialisation authentifiée, puis utilise des files bornées. Sa méthode `error()` signale les échecs IPC ultérieurs.

## Service de Network et erreurs {#service}

`NetworkService` reçoit Engine, Runtime, l’identifiant du Network, un dossier d’état local et une fabrique d’interface. Il expose `participate()`, `configure()`, `disable()`, `pending()`, `publicKey()`, `active()`, `stats()` et `stop()`. L’application fournit l’approbation administrative et sa politique d’interface utilisateur.

Les opérations du thread applicatif lèvent `Error`. Son `code` distingue entrée invalide, usage non autorisé, conflit, transport non pris en charge, congestion, échec système et état fermé. Les files de paquets renvoient `false` en cas de congestion ; consultez les compteurs sans confondre mise en file et accusé de livraison. CyTransport peut lui-même perdre un datagramme accepté et exposer la perte dans ses métriques.

L’ABI C exige des appels sérialisés par handle. `inject()` renvoie 0, -2 pour une file pleine ou -1 pour une entrée invalide ; `poll()` renvoie la longueur, zéro si vide ou -1 pour une entrée invalide. Aucun pointeur Go n’est transmis à C++.
