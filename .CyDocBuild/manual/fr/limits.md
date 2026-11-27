---
id: limits
title: Limites du transport
description: MTU, budgets de fragmentation, tunnels fiables et comportements non fournis.
section: Référence
parent: overview
order: 7
sourceRevision: 1
---

## Périmètre {#scope}

CyPVPN est un VPN unicast de niveau 3 en développement. Il ne fournit ni Ethernet, ni broadcast LAN, ni découverte de jeux par multicast, ni NAT, ni serveur DNS, ni passerelle Internet. Les premières implémentations natives ciblent Windows x64 et Linux x64. macOS/Android nécessitent l’intégration des interfaces et privilèges de leur plateforme et ne sont pas validés ici. Le déploiement du pilote natif Windows doit encore être validé dans un environnement Windows x64 isolé ; la compilation et les tests sans privilèges du moteur et de l’intégration ne valident pas le pilote.

## Tailles des paquets {#mtu}

Le MTU IP par défaut est 1280, ce qui respecte le minimum IPv6. Les données WireGuard ajoutent un en-tête de 16 octets, un tag d’authentification de 16 octets et le padding géré par le moteur amont selon le MTU. Les messages de handshake traversent aussi l’adaptateur. Le chiffré est limité à 2048 octets.

Syncthing annonce 1200 octets par défaut. CyLink retire son en-tête de scope de 17 octets : il reste 1183 octets. L’en-tête de fragment CyPVPN version 1 utilise 24 octets, ce qui laisse 1159 octets chiffrés par fragment plein sur ce chemin. Un paquet IP de 1280 octets nécessite donc plusieurs datagrammes de transport. L’adaptateur relit `maxDatagramSize()` à chaque envoi, traite les changements et refuse moins de 88 octets utiles. Un changement pendant un envoi peut perdre ce paquet ; le trafic suivant utilise la capacité actualisée.

## État borné {#budgets}

| Limite | Budget |
| --- | --- |
| MTU IP | 1280–1420 |
| Paquet WireGuard chiffré | 2048 octets |
| Fragments par paquet | 32 |
| Paquets incomplets par pair | 16 |
| Identifiants de pairs par Network | 64, participant local compris |
| Durée de réassemblage | 2 secondes |
| Trames d’entrée des callbacks | 256 |
| Identifiants de paquets terminés conservés | 256 par pair |
| Clés proposées / streams de contrôle entrants | 64 chacun |
| Durée d’un stream de contrôle partiel | 3 secondes |

Les longueurs invalides, fragments incohérents, doublons et congestions sont comptés. Le réordonnancement est pris en charge ; les paquets incomplets expirent. Aucun protocole fiable de retransmission spécifique ne s’ajoute aux données VPN. WireGuard conserve ses contrôles anti-rejeu. Les contextes distincts par pair ont un coût CPU/mémoire supplémentaire à ces budgets : mesurez la taille de maillage prévue sur la machine cible.

## Tunnels fiables {#latency}

Les datagrammes Syncthing traversent sa connexion fiable entre pairs. Une perte ou un stream partagé bloqué peut retarder les paquets suivants et augmenter la latence. Ce ne sont pas des datagrammes UDP indépendants, et la bibliothèque ne garantit pas une faible latence pour les jeux avec ce backend. La congestion peut encore perdre des datagrammes acceptés ; combinez les compteurs CyPVPN avec les métriques de lien CyTransport.

Le routage natif refuse les préfixes VPN en chevauchement et les routes système existantes au lieu de les isoler par routage de politique. L’hôte doit fournir les adresses de destination du transport physique, y compris leurs changements après reconnexion. L’allocation repose sur une autorité persistante unique, sans consensus distribué. L’installation du helper, la distribution du pilote signé et le lancement privilégié relèvent du déploiement applicatif.
