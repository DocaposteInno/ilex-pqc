# Activer l'échange de clés hybride sur un service

Catégorie A. Chaque bloc donne la directive, la version minimale et la commande de preuve. Les lignes
marquées « vérifié » ont été appliquées sur le logiciel réel et mesurées avec `probe_tls.py` ou
`probe_ssh.py` le 2026-12-03 ; les autres viennent de la documentation et restent à prouver par la
mesure après changement.

## Sommaire

- [TLS : principe](#tls--principe)
- [nginx](#nginx) · [Apache httpd](#apache-httpd) · [HAProxy](#haproxy)
- [OpenSSH](#openssh)
- [IPsec / strongSwan](#ipsec--strongswan)
- [Autres terminaisons TLS](#autres-terminaisons-tls)
- [Durcir ensuite](#durcir-ensuite)

## TLS : principe

L'échange hybride n'existe qu'en TLS 1.3 (RFC 10024). Le serveur doit être lié à OpenSSL 3.5 ou plus
(ou à une bibliothèque équivalente : BoringSSL, AWS-LC).

Deux groupes, deux rôles : le plus solide et le plus répandu ne sont pas le même.

| Groupe | Niveau | Composante classique | Clients |
| --- | --- | --- | --- |
| `SecP384r1MLKEM1024` | ML-KEM-1024, le plus haut (niveau 5 ; exigé par CNSA 2.0) | P-384, hors des familles visées par l'alerte de décembre 2026 | bibliothèques récentes ; pas les navigateurs à ce jour |
| `X25519MLKEM768` | ML-KEM-768 (niveau 3 ; minimum recommandé par le BSI) | X25519, courbe de 256 bits | tous les navigateurs et clients récents |

Choisir selon qui se connecte :

- **Les deux extrémités sont maîtrisées** (flux internes, entre services, partenaires équipés), ou
  la donnée doit rester confidentielle très longtemps : `SecP384r1MLKEM1024` en tête. C'est le
  choix le plus solide : ML-KEM-1024 est la cible de l'avis NSA de décembre 2026 (CNSA 2.0), et le
  CIRG recommande, depuis les travaux de fin 2026 sur les réseaux structurés, de « choose the highest
  security level each application can support ».
- **Clients non maîtrisés** (Web public) : garder `X25519MLKEM768`, seul groupe hybride que les
  navigateurs proposent, en le plaçant après le précédent.

Liste recommandée pendant la transition, du plus solide au repli classique :
`SecP384r1MLKEM1024:X25519MLKEM768:secp384r1`.

L'ordre du serveur ne suffit pas à imposer le plus solide. En TLS 1.3 le client envoie une clé pour
un ou deux groupes seulement, d'ordinaire le premier de sa liste, et le serveur choisit parmi ceux-là.
Mesuré avec `openssl s_server` 3.5.7 et cette liste : un client qui place `SecP384r1MLKEM1024` en tête
l'obtient ; un client qui place `X25519MLKEM768` en tête obtient `X25519MLKEM768`, même avec la
préférence serveur activée. La préférence serveur ne joue que si le client envoie une clé pour les
deux groupes. Obtenir ML-KEM-1024 se règle donc aussi côté client ; la sonde donne ce que le serveur
accepte, la capture ce que les clients obtiennent réellement. Ajouter `X25519` en dernier seulement si des clients
anciens l'exigent : c'est une courbe de 256 bits.

Les exemples ci-dessous utilisent cette liste.

Avec OpenSSL 3.5, un serveur sans directive propose déjà `X25519MLKEM768` (vérifié sur nginx 1.29) :
écrire quand même la liste, pour qu'un durcissement ultérieur ne la retire pas par accident.

## nginx

Vérifié : nginx 1.29.8, OpenSSL 3.5.5.

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:secp384r1;
```

Preuve : `nginx -V` (ligne « built with OpenSSL »), `nginx -t`, rechargement, puis `probe_tls.py`.

## Apache httpd

Vérifié avec la liste `X25519MLKEM768:X25519` : httpd 2.4.71, OpenSSL 3.5.9.

```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups SecP384r1MLKEM1024:X25519MLKEM768:secp384r1
```

Preuve : `apachectl -t`, rechargement, sonde.

## HAProxy

Vérifié avec la liste `X25519MLKEM768:X25519:secp384r1` : HAProxy 3.2.28, OpenSSL 3.5.

```haproxy
global
  ssl-default-bind-curves SecP384r1MLKEM1024:X25519MLKEM768:secp384r1
```

Ou par ligne `bind` : `bind :443 ssl crt /chemin/cert.pem curves SecP384r1MLKEM1024:X25519MLKEM768:secp384r1`.
Pour les connexions vers les serveurs : `ssl-default-server-curves`. Preuve : `haproxy -c -f`, sonde.

## OpenSSH

Vérifié : OpenSSH 10.0, qui propose `mlkem768x25519-sha256` par défaut. Disponible depuis la 9.9 ;
`sntrup761x25519-sha512` depuis la 9.0.

Sur un serveur récent, il n'y a souvent rien à ajouter : c'est une directive `KexAlgorithms`
restrictive, héritée d'un ancien durcissement, qui retire l'hybride. La corriger :

```sshd_config
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
```

OpenSSH n'offre pas d'échange hybride de niveau supérieur à ML-KEM-768 : c'est le plus solide
disponible. Retirer `curve25519-sha256` dès que tous les clients sont en version 9.9 ou plus.

Preuve : `sshd -t`, rechargement en gardant une session ouverte, puis `probe_ssh.py`. Côté client,
`ssh -Q kex` liste ce qu'il connaît ; la même directive vaut dans `ssh_config`.

Les clés d'hôte et les clés d'utilisateur restent classiques : c'est de l'authentification,
catégorie C.

## IPsec / strongSwan

Non vérifié sur le logiciel. strongSwan 6.0 ou plus, avec le greffon `ml`. L'échange hybride IKEv2
ajoute ML-KEM comme échange additionnel (RFC 9370) :

```
connections.<nom>.proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024
connections.<nom>.children.<nom>.esp_proposals = aes256gcm16-ecp384-ke1_mlkem1024
```

Les deux extrémités doivent le supporter ; prévoir la fragmentation IKE (`fragmentation = yes`), les
messages étant plus gros. Preuve : `swanctl --list-sas` montre les échanges négociés.

## Autres terminaisons TLS

Non vérifiés ici. Chercher dans la documentation de la version installée le réglage des « groupes »
ou « courbes » TLS, appliquer la même liste, et prouver par la sonde.

| Logiciel | Réglage à chercher |
| --- | --- |
| Envoy | `ecdh_curves` du contexte TLS |
| Caddy | `curves` du bloc `tls` |
| Traefik | `curvePreferences` des options TLS |
| JVM (Tomcat, Spring Boot...) | propriété `jdk.tls.namedGroups` ; l'hybride demande un JDK qui l'implémente (JEP 527) |
| Services de cloud, CDN | politique TLS du répartiteur ou de la distribution |

## Durcir ensuite

Quand les journaux montrent que tous les clients négocient l'hybride (nginx :
`$ssl_curve` dans le format de journal ; OpenSSH : `LogLevel VERBOSE`), retirer les groupes
classiques de la liste, puis TLS 1.2. C'est un second changement, mesuré de la même façon : la sonde
doit alors rendre « hybride seul ».
