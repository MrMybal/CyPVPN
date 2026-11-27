---
id: security
title: Identité et autorisation
description: Garder les clés privées locales et approuver les liens exacts entre pairs, clés et adresses.
section: Sécurité
parent: overview
order: 4
sourceRevision: 1
---

## Identité {#identity}

Créez une clé privée WireGuard aléatoire indépendante pour chaque nœud et chaque Network. `Identity::generate()` utilise la source aléatoire cryptographique Go et le support X25519 amont. Les identifiants de Network, invitations et PeerIds sont publics ; ils ne servent jamais de graines aux clés privées.

`Identity::loadOrCreate()` utilise une création exclusive et des permissions de fichier privées. Linux refuse les liens symboliques, un propriétaire différent et les accès groupe/autres. Windows vérifie le propriétaire et la liste de contrôle d’accès, puis refuse les points de réanalyse. Un fichier de clé mal formé ou partiellement écrit provoque un refus, sans remplacement silencieux de l’identité. Gardez le dossier d’état privé et sauvegardez les clés de façon sûre.

Chaque pair de transport autorisé dispose d’un contexte WireGuard amont séparé ne contenant que sa clé publique liée. Ces contextes partagent une identité de Network et une interface virtuelle. Le PeerId extérieur authentifié sélectionne ainsi le pair cryptographique avant le traitement du paquet par WireGuard, sans modifier son handshake ni sa cryptographie. Les sources correspondent à des AllowedIPs hôtes exacts ; la frontière locale refuse aussi l’adresse source d’un autre membre et toute destination de forwarding.

## Adresses stables {#addresses}

`AddressPool` est un allocateur persistant avec détection de collisions, détenu par une seule autorité administrative. Son journal possède un verrou système exclusif. Les préfixes font partie de l’en-tête ; les modifier ne peut pas réinterpréter silencieusement les baux existants. Jusqu’à 64 baux sont conservés, y compris les participants retirés, pour éviter une réattribution accidentelle. Le journal est limité à 1 Mio et refuse les enregistrements endommagés ou incomplets.

`allocate(peer, key)` renvoie un lien exact existant ou alloue une paire IPv4/IPv6 libre. Il refuse les substitutions de clés ; `rotateKey()` est une opération administrative explicite. Publiez la liste obtenue par la configuration de Network autorisée. Plusieurs journaux administratifs indépendants ne constituent pas un consensus distribué : utilisez une autorité d’allocation unique et coordonnez les changements administratifs.

## Révocation {#revocation}

La révocation d’appartenance CyLink ferme les sessions cloisonnées du pair exclu. Le service retire le pair et ses réassemblages, supprime ses annonces en attente et arrête le VPN local si ce nœud perd son appartenance ou son consentement. Le propriétaire persiste le retrait dans la liste VPN. Les autres Networks utilisent des scopes et des clés indépendants.

WireGuard fournit l’authentification du handshake, le chiffrement et l’anti-rejeu. CyPVPN ne réimplémente pas ces mécanismes. Protégez l’application, sa configuration administrative, l’état local et l’installation du helper privilégié ; la bibliothèque ne protège pas contre un administrateur local compromis.
