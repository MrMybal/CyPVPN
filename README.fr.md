<table width="100%"><tr>
<td width="300" align="left" valign="top"><a href="Documentation/Documentation.html#/fr/overview">Manuel</a><br><a href="https://github.com/MrMybal/CyPVPN">Dépôt</a><br><a href="README.md">English</a> · Français</td>
<td width="400" align="center" valign="middle"><strong>CyPVPN</strong></td>
<td width="300" align="right" valign="top"><a href="LICENSE">MIT — code CyPVPN</a><br><a href="VERSION.fr.md">0.1.0</a><br><strong>EN DÉVELOPPEMENT</strong><br>C++20 · Windows x64 / Linux x64</td>
</tr></table>

# CyPVPN

Bibliothèque VPN headless de niveau 3 permettant aux membres autorisés de Networks indépendants de communiquer par IP privée. Le véritable moteur WireGuard chiffre les paquets ; l’adaptateur CyTransport les transporte sur les sessions existantes. Le service CyLink optionnel utilise `Engine::scopedTransport(networkId, "cypvpn-v1")`.

Version de développement distribuée sous forme de sources : consultez les [notes de version et limites](VERSION.fr.md). Aucune release binaire ni maturité de production n’est annoncée. Les sockets natifs Linux sont validés ; les tests du moteur et de l’intégration Windows passent, mais Wintun doit encore être validé dans un Windows isolé. macOS et Android possèdent des points d’abstraction mais ne sont pas des plateformes validées.

Chaque Network possède sa clé locale aléatoire, sa liste publique de participants autorisés, ses préfixes et son interface virtuelle. La participation est un choix local ; les propriétaires et administrateurs contrôlent la configuration du VPN. Une exclusion révoque le scope du membre et son pair WireGuard sans arrêter les autres Networks. `ReadOnly` n’est pas transformé automatiquement en règle de filtrage IP.

`CyPVPN::Core` ne dépend ni de CyLink, ni de Syncthing, ni d’une interface utilisateur. `CyPVPN::Transport`, `CyPVPN::CyLink` et `CyPVPN::System` sont des cibles optionnelles séparées. Le service utilise une ressource `vpn.wireguard` sans chemin local et ne modifie pas le cycle de vie des plugins de dossiers ou de Git.

Cette version transporte l’unicast IPv4 et IPv6. Elle ne fournit ni Ethernet, ni broadcast LAN, ni découverte automatique des jeux, ni NAT, ni passerelle Internet, ni forwarding entre Networks. Le DNS global et la route Internet par défaut ne sont pas modifiés.

---

## Compiler et démarrer

Prérequis : CMake 3.24+, C++20, Go 1.23.1+ et un compilateur C pour cgo. Les adaptateurs activés nécessitent les dépôts voisins CyTransport/CyLink ou leurs paquets installés. Sous Windows, cgo exige un compilateur C MinGW compatible, indépendamment du compilateur C++.

```sh
git clone https://github.com/MrMybal/CyPVPN.git
cd CyPVPN
```

Le manuel interactif complet accompagne les sources : ouvrez `Documentation/Documentation.html` localement. GitHub affiche le code HTML sans exécuter le lecteur. Utilisez le [suivi des problèmes](https://github.com/MrMybal/CyPVPN/issues) pour signaler un défaut.

Préparez explicitement les modules Go épinglés, puis compilez hors réseau :

```sh
go -C bridge mod download
go -C bridge mod verify
go -C bridge mod vendor
cmake -S . -B build/dev -G Ninja -DCYPVPN_GO=/absolute/path/to/go
cmake --build build/dev --parallel 6
ctest --test-dir build/dev --output-on-failure
```

Les scripts Windows peuvent retrouver les outils de développement présents dans le dépôt voisin CyLink :

```powershell
./tools/prepare.ps1
./tools/build.ps1
```

Le script de compilation accepte `-Go`, `-CC`, `-CXX`, `-CMake`, `-Build` et `-Regression`. La configuration CMake ne télécharge aucune dépendance ; les compilations Go utilisent le dossier vendor préparé, avec l’accès réseau désactivé.

```sh
build/dev/examples/cypvpn_standalone "$PWD/build/dev/bridge/libcypvpn-wireguard.so"
build/dev/examples/cypvpn_cylink "$PWD/build/dev/bridge/libcypvpn-wireguard.so" "$PWD/build/example-state"
```

Sous Windows, utilisez `.exe` et `cypvpn-wireguard.dll`. Avec LLVM-MinGW, son dossier `bin` doit figurer dans le PATH du processus ; le script le configure. Les deux exemples utilisent une interface mémoire bornée et le véritable WireGuard. L’exemple CyLink crée les Engines, échange une invitation, persiste les clés et les baux avec détection de collisions, puis transporte IPv6 par le scope du Network. Les sockets du système utilisent le [helper d’interface séparé](Documentation/Documentation.html#/fr/system).

<details><summary>Cœur indépendant et installation</summary>

```sh
cmake -S . -B build/core -DCYPVPN_WITH_CYLINK=OFF -DCYPVPN_WITH_TRANSPORT=OFF -DCYPVPN_BUILD_TESTS=OFF -DCYPVPN_BUILD_EXAMPLES=OFF -DCYPVPN_GO=/absolute/path/to/go
cmake --build build/core
cmake --install build/core --prefix /your/application/dependencies
```

```cmake
find_package(CyPVPN 0.1 CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE CyPVPN::Core)
# Composants installés optionnels : System, Transport, CyLink.
```

Chargez le pont Go depuis un chemin absolu fiable. Gardez `Runtime` vivant pendant l’utilisation des services de Network. Chaque `Node` reçoit son transport authentifié, son interface et sa configuration administrative autorisée. Il ne lance ni connexion physique ni découverte.
</details>

## Sécurité et limites

Les annonces de clés publiques sont liées à l’expéditeur authentifié et au Network exact, puis soumises à l’approbation d’un administrateur. Les clés privées restent locales avec des permissions privées. L’allocateur persistant verrouille son journal, détecte les collisions et conserve les baux retirés. Modifier une clé déjà liée exige une rotation explicite.

L’adaptateur réserve le canal `0xD7` dans le scope dédié. Un en-tête de 24 octets fragmente les paquets chiffrés de 2048 octets maximum en 32 fragments au plus. Le réassemblage est limité à 16 paquets par pair, 64 pairs par Network et deux secondes. Les files des callbacks contiennent au plus 256 trames. Des compteurs exposent pertes, congestion et trames invalides ; un transport sans datagrammes est refusé clairement.

Les datagrammes Syncthing de 1200 octets laissent 1183 octets après l’en-tête de scope CyLink de 17 octets. La fragmentation du chiffré prend en compte les en-têtes, le tag et le padding WireGuard tout en gardant un MTU IP de 1280. Ces datagrammes partagent la connexion fiable Syncthing et peuvent subir un blocage en tête de ligne ; ils ne constituent pas un chemin UDP indépendant.

Le helper natif accepte un seul client local authentifié et une configuration d’interface stricte. Il refuse les routes en chevauchement et les interfaces existantes, ajoute uniquement les routes privées du VPN et nettoie sa propre interface éphémère. L’application hôte doit fournir les IP de destination réelles du transport pour vérifier la récursion : CyTransport ne les expose pas actuellement. Déployez le helper privilégié et le pilote Windows dans un dossier fiable.

---

## Licence

Le code CyPVPN est sous [MIT](LICENSE). Les dépendances gardent leurs licences ; les [notices complètes et versions exactes](THIRD_PARTY_NOTICES.md) accompagnent le projet.

| Bibliothèque · source | Licence · texte | Utilisation / périmètre |
| --- | --- | --- |
| [wireguard-go](https://git.zx2c4.com/wireguard-go/) | [MIT](notices/wireguard-go.txt) | Moteur de protocole en production |
| [Go et bibliothèques x](https://go.dev/) | [BSD-3-Clause](notices/go.txt), textes dans `notices/` | Runtime, cryptographie et système |
| [Wintun](https://www.wintun.net/) | [Prebuilt Binaries License](notices/wintun-binaries.txt), wrapper Go [MIT](notices/wintun-go.txt) | Pilote Windows officiel signé, optionnel |
| [CyTransport](https://github.com/MrMybal/CyTransport), [CyLink](https://github.com/MrMybal/CyLink) | [MIT](notices/CyTransport.txt), [MIT](notices/CyLink.txt) | Adaptateurs optionnels |
| [gVisor](https://gvisor.dev/), [google/btree](https://github.com/google/btree) | [Apache-2.0](notices/gvisor.txt), [Apache-2.0](notices/google-btree.txt) | Tests uniquement, absents du pont de production |
| [CyDoc](https://github.com/MrMybal/CyDoc) | [MIT](notices/CyDoc.txt) | Génération et lecteur du manuel |

## Références

[Manuel anglais](Documentation/Documentation.html#/en/overview) · [Manuel français](Documentation/Documentation.html#/fr/overview) · [API C++ publique](include/CyPVPN/CyPVPN.hpp) · [WireGuard](https://www.wireguard.com/) · [CyLink](https://github.com/MrMybal/CyLink) · [CyTransport](https://github.com/MrMybal/CyTransport)
