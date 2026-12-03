---
name: crypto-audit-host
description: Audits the cryptography a server or network service actually negotiates and is configured with - TLS key-exchange groups (including post-quantum hybrids such as X25519MLKEM768), certificate chain algorithms, SSH key exchange and host keys, the settings in nginx, Apache, HAProxy, sshd, strongSwan, Wi-Fi or JVM configuration files, and what sessions really negotiate in a network capture (passive detection from a pcap) - and writes a CycloneDX CBOM. Use whenever the user asks whether a server, endpoint, URL, VPN, bastion or infrastructure is post-quantum ready, quantum-safe or still uses classical key exchange, wants a TLS or SSH crypto audit, wants to detect weak or legacy cryptography still in use in live traffic, or wants to check that a hybrid ML-KEM configuration is really in effect.
---
# crypto-audit-host

Mesure ce qu'un service négocie réellement, lit ce que ses fichiers de configuration demandent, et
relève dans une capture réseau ce que les clients obtiennent vraiment. Le
résultat est un CBOM (inventaire CycloneDX 1.7) par surface, que `crypto-risk-report` classe ensuite.

Les chemins `scripts/` et `references/` sont relatifs à ce dossier. Python 3.9 ou plus, sans dépendance.

## Avant de sonder

Une sonde ouvre des connexions vers la cible. Ne sonder que des hôtes que l'utilisateur administre ou
pour lesquels il a un accord, et le lui faire confirmer si ce n'est pas dit. Chaque sonde se limite à
des poignées de main : aucune authentification n'est tentée, aucune donnée applicative n'est envoyée.

## Étapes

1. **Lister les cibles** avec leur port et leur exposition (`external` si joignable depuis Internet,
   sinon `internal`) : frontaux, équilibreurs, mais aussi les flux internes (bases de données, bus de
   messages, mTLS entre services). Un CDN hybride devant une origine classique ne protège que le
   premier tronçon.
2. **Vérifier le client OpenSSL** : `openssl version`. Il faut la version 3.5 ou plus pour tester les
   groupes ML-KEM. Sinon, passer un autre binaire ou un conteneur par `--openssl` (étape 3). Avec un
   client trop ancien, le script rend « non testé » : ne jamais le traduire par « non supporté ».
3. **Sonder TLS** :

   ```sh
   python3 scripts/probe_tls.py hôte:443 autre:8443 --exposure external --out inventaire-tls.cbom.json
   ```

   Options : `--starttls smtp|imap|postgres|ldap|...` pour un service qui démarre en clair ;
   `--openssl "docker run --rm -i --network host <image avec OpenSSL 3.5>"` si le client local est
   trop ancien. Le script essaie chaque groupe séparément, lit la chaîne de certificats, et relève la
   suite de chiffrement négociée et si AES-128 est accepté.
4. **Sonder SSH** :

   ```sh
   python3 scripts/probe_ssh.py hôte:22 --exposure internal --out inventaire-ssh.cbom.json
   ```

5. **Lire les configurations**, si l'on a accès au système de fichiers du serveur (ou à une copie,
   une image de conteneur extraite, un dépôt d'infrastructure). Les configurations Wi-Fi
   (`hostapd.conf`, `wpa_supplicant.conf`) sont lues aussi :

   ```sh
   python3 scripts/scan_configs.py /etc/nginx /etc/ssh /etc/haproxy /etc/swanctl --out inventaire-config.cbom.json
   ```

6. **Observer le trafic réel**, quand une capture est possible (elle demande les droits
   d'administration sur la machine ou un port miroir, et l'accord de l'utilisateur) :

   ```sh
   tcpdump -i <interface> -w capture.pcap 'tcp port 443 or tcp port 22'
   python3 scripts/scan_pcap.py capture.pcap --out inventaire-trafic.cbom.json
   ```

   Sans capture sous la main, `assets/exemple.pcap` (nginx et OpenSSH, huit sessions) permet de
   voir la forme du résultat. `tcpdump` écrit du pcap classique ; un fichier pcapng (Wireshark) se
   convertit avec `tcpdump -r capture.pcapng -w capture.pcap`.

   La sonde dit ce que le serveur *accepte* ; la capture dit ce que les clients *obtiennent*, session
   par session, avec l'adresse de chaque client. C'est elle qui montre quels clients négocient
   encore du classique, et qui prouve qu'un retrait est possible. Capturer sur le chemin des vrais
   clients (interface publique, répartiteur, port miroir) : une capture locale ne montre que
   l'adresse de la machine. Rien n'est déchiffré : seul le début en clair des sessions est lu.
7. **Croiser sonde, configuration et trafic.** Ils répondent à des questions différentes ; lire
   [references/lire-les-resultats.md](references/lire-les-resultats.md) pour interpréter les verdicts,
   les écarts entre les deux, et les cas IPsec, bases de données et STARTTLS.
8. **Rendre**, par hôte : le verdict d'échange de clés, le verdict d'authentification (certificats,
   clés d'hôte), les groupes classiques encore acceptés, le chiffrement symétrique (AES-128 accepté
   ou non), la part des sessions observées sans post-quantique, les hôtes injoignables, et les
   fichiers CBOM.
   Proposer `crypto-risk-report` pour le classement, puis `crypto-remediate` pour corriger.

Les sondes rendent le code 0 quand tous les hôtes ont répondu, 2 quand l'un d'eux est injoignable
(son `status` et son `error` le disent en clair), 3 quand OpenSSL manque. `probe_ssh.py` donne aussi
`authentification` (clés d'hôte) et `encore_fondé_sur_sha1` : `ssh-rsa` signe avec SHA-1 alors que
`rsa-sha2-512` utilise la même clé avec SHA-2, et `diffie-hellman-group14-sha1` hache en SHA-1.

## Lire un verdict TLS

| Verdict du script | Sens |
| --- | --- |
| hybride seul | Tout client doit négocier un groupe post-quantique. |
| hybride accepté, mais le serveur accepte encore le classique | Seuls les clients qui proposent l'hybride sont protégés ; un client ancien ou un attaquant actif sur TLS 1.2 obtient du classique. C'est l'état normal d'une transition. |
| aucun échange de clés post-quantique | Tout le trafic capté aujourd'hui est déchiffrable plus tard. |
| NON TESTÉ | Le client OpenSSL ne connaît pas ML-KEM : refaire avec `--openssl`. |

L'authentification est jugée à part : un serveur peut avoir un échange hybride et un certificat RSA.
C'est aujourd'hui le cas général sur le Web public, où les certificats post-quantiques ne sont pas
encore émis.

## Pièges

- TLS 1.2 n'a pas d'échange hybride. Un serveur limité à TLS 1.2 ne peut pas être post-quantique,
  quoi que dise sa liste de courbes.
- Une directive absente du fichier ne veut pas dire « rien » : le logiciel prend ses valeurs par
  défaut, qui dépendent de sa version. Seule la sonde tranche.
- Le groupe par défaut annoncé par le script dépend de ce que *ce* client propose. La liste des
  groupes acceptés, testés un par un, est la mesure fiable.
- Derrière un équilibreur, plusieurs serveurs peuvent répondre différemment : relancer la sonde, et
  sonder les serveurs directement quand c'est possible.
