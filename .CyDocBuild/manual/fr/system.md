---
id: system
title: Interfaces natives et routage
description: Déployer le helper privilégié minimal en gardant l’application sans privilèges.
section: Intégration
parent: overview
order: 5
sourceRevision: 1
---

## Helper séparé {#helper}

Liez `CyPVPN::System` et incluez `<CyPVPN/System.hpp>`. Lancez `cypvpn_helper` séparément avec les droits d’administration. L’application et WireGuard restent sans privilèges. Chaque helper sert un Network et accepte un seul client local dont l’identifiant de processus est explicite. Le client vérifie également le PID attendu du helper.

Sous Windows, utilisez un pipe local commençant par `\\.\pipe\CyPVPN-`, une liste de contrôle d’accès limitée au même utilisateur et le PID réel du client. Les clients distants sont refusés. Lancez le helper comme processus élevé de cet utilisateur, depuis un emplacement d’installation fiable contrôlé par un administrateur :

```text
cypvpn_helper <local-pipe> <client-pid> <absolute-wintun-dll>
```

Obtenez la distribution officielle signée Wintun 0.14.1 amd64 avec `go run tools/fetch-wintun.go <destination>`. Le téléchargement vérifie le SHA-256 publié de l’archive ; le helper vérifie aussi le SHA-256 exact de la DLL. Préservez sa licence binaire séparée. Une compilation de développement ne remplace pas un helper installé dans un emplacement fiable.

Sous Linux, lancez le helper root avec un socket Unix sous `/run/`, dans un dossier appartenant au client et de mode 0700 :

```text
sudo cypvpn_helper <socket-path> <client-pid> <client-uid>
```

Les permissions et `SO_PEERCRED` authentifient le client ; l’application exige un helper root au PID attendu. Les PID sont fournis par l’application ou son lanceur et ne sont pas devinés. Le helper expose un protocole de configuration et de paquets borné et versionné, jamais des commandes shell arbitraires.

## Connecter {#connect}

```cpp
cypvpn::SystemRequest request{config, localPeer, transportDestinationIPs};
auto nic = cypvpn::SystemInterface::connect(endpoint, helperPid, request);
```

La requête fournit les préfixes privés, adresses locales, MTU et IP de destination réelles du transport. CyTransport n’expose pas actuellement ces adresses de sockets ; l’hôte doit donc les fournir et les maintenir, y compris après reconnexion. Refusez ou reconfigurez le VPN si une nouvelle destination du transport appartient à un préfixe VPN.

## Routes et nettoyage {#routes}

L’initialisation est sérialisée entre helpers pour éviter les chevauchements concurrents. Les noms d’interface existants et les routes système hors défaut en chevauchement sont refusés. IPv4 exige un préfixe RFC1918 de /16 à /24, IPv6 un préfixe ULA /64, et le MTU va de 1280 à 1420. Les adresses locales sont des adresses hôtes. Seules les deux routes privées du VPN sont créées ; les routes par défaut, le DNS global et le NAT sont inchangés. Le forwarding est désactivé sur l’interface créée, et Node refuse aussi les paquets IP à transférer.

Linux utilise un TUN éphémère non persistant et rtnetlink. Windows utilise la DLL Wintun signée intacte et les API IP Helper. Un échec d’initialisation annule seulement les objets créés par le helper. Fermer l’IPC l’arrête et ferme son interface ; n’adoptez ni ne supprimez des adaptateurs étrangers. `SystemInterface::error()` expose les échecs asynchrones. Les changements de préfixes, de MTU ou d’adresse locale nécessitent une nouvelle interface et un nouveau helper.
