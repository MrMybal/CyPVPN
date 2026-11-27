# CyPVPN 0.1.0 — EN DÉVELOPPEMENT

Version de développement distribuée sous forme de sources. Aucune release binaire ni maturité de production n’est annoncée.

L’implémentation fournit un cœur C++20, un pont Go ABI 1 vers WireGuard,
un adaptateur CyTransport avec fragmentation bornée, un service de Network CyLink
sans chemin local et des helpers séparés pour Wintun sous Windows et TUN sous Linux.

Il s’agit d’un réseau IP unicast de niveau 3. Les trames Ethernet, le broadcast LAN,
la découverte des jeux, le NAT, la passerelle Internet, le DNS global et le forwarding
entre Networks ne sont pas fournis. macOS et Android disposent de points d’abstraction,
mais ne sont pas des plateformes validées.

Les sockets TCP et UDP natifs Linux IPv4/IPv6 sont validés. Les tests du moteur Windows
et de l’intégration CyLink/Syncthing passent ; la création Wintun, le routage et l’IPC privilégié
doivent encore être validés dans un environnement Windows x64 isolé. Signalez les défauts via
le [suivi des problèmes](https://github.com/MrMybal/CyPVPN/issues) ; aucun inventaire de défauts confirmés n’est encore publié.

L’administration utilise une liste explicite et autorisée. Les annonces de clés publiques
sont liées à leur expéditeur authentifié et ne s’autorisent pas elles-mêmes. L’allocation
automatique repose sur un journal persistant, détenu par un seul administrateur et limité
à 64 baux conservés. Les changements de préfixes, de MTU ou d’adresse locale redémarrent
l’interface ; les changements de pairs réinitialisent les sessions cryptographiques.

Le déploiement du helper natif exige un administrateur et un emplacement de binaire fiable.
Le contrat CyTransport actuel n’expose pas les destinations des sockets physiques ;
l’application hôte doit les fournir et les maintenir pour vérifier le routage.
Les datagrammes Syncthing partagent sa connexion fiable et peuvent subir un blocage en tête de ligne.
