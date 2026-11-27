---
id: overview
title: CyPVPN
description: Communication privée IPv4 et IPv6 sur les sessions de pairs authentifiées existantes.
section: Guides
order: 0
sourceRevision: 1
---

## Networks IP privés {#purpose}

CyPVPN 0.1.0 est une bibliothèque headless C++20 en développement. Une application peut activer un VPN de niveau 3 indépendant pour chaque groupe de participants autorisés. Chaque VPN possède sa liste d’adresses stables, une identité WireGuard locale aléatoire distincte et sa propre interface virtuelle.

Avec une interface native, les sockets TCP et UDP ordinaires communiquent par ces adresses privées. L’interface mémoire bornée fournit la même frontière de paquets aux applications et aux tests sans privilèges, sans modifier les routes du système.

## Chemin d’un paquet {#path}

Paquet IP local → interface virtuelle → WireGuard amont → paquet WireGuard chiffré → transport authentifié du pair → WireGuard distant → interface virtuelle distante.

Le service CyLink optionnel obtient son transport par `Engine::scopedTransport(networkId, "cypvpn-v1")`. Plusieurs Networks peuvent partager les sessions physiques CyLink tout en gardant des moteurs cryptographiques, appartenances, adresses et scopes distincts. Aucune nouvelle connexion Internet ni découverte n’est ajoutée.

## Commencer {#start}

- [Compiler et lancer un exemple](doc:quickstart#build).
- [Utiliser la bibliothèque indépendante](doc:standalone#node).
- [Intégrer les Networks CyLink](doc:cylink#service).
- [Déployer les interfaces natives](doc:system#helper).
- [Comprendre les autorisations et les clés](doc:security#identity).
- [Consulter l’API publique](doc:api#targets) et les [limites](doc:limits#scope).

La bibliothèque transporte l’unicast IPv4/IPv6. Elle n’implémente ni trames Ethernet, ni broadcast LAN, ni découverte automatique des jeux, ni NAT, ni passerelle Internet. Le code CyPVPN est sous MIT ; les dépendances amont conservent leurs licences.
