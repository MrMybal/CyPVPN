---
id: cylink
title: Networks CyLink
description: Séparer la participation locale de la configuration administrative du VPN.
section: Intégration
parent: overview
order: 3
sourceRevision: 1
---

## Attacher le service {#service}

Liez `CyPVPN::CyLink` et incluez `<CyPVPN/CyLink.hpp>`. Construisez un `NetworkService` pour chaque Network de ce nœud. Fournissez l’Engine existant, Runtime, l’identifiant du Network, un dossier d’état local privé et une fabrique d’interface. Gardez Engine et Runtime vivants jusqu’à l’arrêt du service.

Le service obtient `Engine::scopedTransport(networkId, vpnResourceId)`, où `vpnResourceId` vaut `cypvpn-v1`. Il réutilise les sessions physiques de l’Engine. Il n’appelle aucune nouvelle routine connect/listen du backend, n’ouvre pas de socket UDP WireGuard indépendant et n’installe aucune découverte.

## Autoriser et participer {#participation}

`participate(true)` enregistre le consentement local. `participate(false)` arrête l’interface et le VPN locaux en préservant les autres services. Le consentement est indépendant des rôles Owner/Admin/Member/ReadOnly. La valeur `publicKey()` du service peut être annoncée ; sa clé privée n’est jamais synchronisée.

Les propriétaires et administrateurs appellent `configure(config)` avec une liste explicite ne contenant que des membres actuels. Un stream fiable `cypvpn.control/1` transporte une auto-annonce versionnée de 36 octets. `pending()` expose les clés proposées, liées aux expéditeurs authentifiés. L’application doit les approuver avant leur ajout à la configuration administrative. Ce protocole ne permet ni d’annoncer une adresse ni de remplacer la clé d’un autre pair.

`disable()` supprime la configuration VPN de tous les participants et exige les droits d’administration. Une exclusion est appliquée par la révocation du scope CyLink, le filtrage local des membres et le retrait du pair WireGuard. Le propriétaire retire aussi les participants exclus de la liste VPN persistante.

## Ressources sans chemin {#resources}

La configuration publique administrative est une ressource `vpn.wireguard` dont `localPath` est vide. `NetworkService` prend explicitement en charge son cycle de vie ; ce n’est pas une instance `IShareProvider` et aucun faux dossier n’est créé. Le comportement existant de `folder.raw` et `git.p2p` est conservé. Aucune modification des sources CyLink n’est nécessaire.

Utilisez `active()` et `stats()` pour l’état local, les erreurs et les compteurs. Les membres, clés publiques et adresses restent consultables dans la configuration de la ressource. Les transitions peuvent réinitialiser les handshakes de ce Network, sans réinitialiser les autres services de Network.
