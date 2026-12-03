# Interpréter sondes et configurations

À lire à l'étape 7.

## Sonde et configuration ne disent pas la même chose

| Situation | Lecture |
| --- | --- |
| La configuration liste un groupe hybride, la sonde ne l'obtient pas | La bibliothèque TLS du serveur est trop ancienne (OpenSSL avant 3.5), un autre bloc de configuration l'emporte, ou un équipement intermédiaire termine TLS avant le serveur. Chercher lequel répond vraiment. |
| La sonde obtient un groupe hybride, la configuration n'en dit rien | Valeur par défaut de la bibliothèque. C'est fragile : une mise à jour ou un durcissement peut la retirer. Recommander de l'écrire explicitement. |
| La configuration interdit un groupe classique, la sonde l'obtient | Le fichier lu n'est pas celui que le service a chargé, ou le service n'a pas été rechargé. |

Quand on n'a que la configuration, le dire : le constat porte sur l'intention, pas sur le service.

## Ce que dit une capture

`scan_pcap.py` compte les sessions par serveur, protocole, échange de clés et chiffrement.

| Observation | Lecture |
| --- | --- |
| Le serveur accepte l'hybride (sonde) et toutes les sessions observées sont hybrides | Le repli classique peut être retiré : aucun client ne s'en sert sur la période capturée. |
| Des sessions classiques subsistent | Identifier ces clients (adresse source dans la capture, journaux du serveur) avant tout retrait. |
| Échange de clés « RSA » en TLS 1.2 | Transport de clé RSA : aucune confidentialité persistante, le pire cas pour la capture en vue d'un déchiffrement ultérieur. |
| `sessions_avec_nouvelle_tentative` non vide | Le serveur a refusé le premier groupe du client (HelloRetryRequest) : le plus souvent un client hybride face à un serveur classique. Le serveur est à migrer, le client est prêt. |
| `sessions_non_lues` supérieur à zéro | Réponses du serveur tronquées ou illisibles : le décompte est incomplet, recapturer avant de conclure. |
| Un serveur absent de l'inventaire apparaît | Un service a été oublié : l'ajouter aux cibles. |

Une capture ne vaut que pour sa durée et son point de mesure : dire les deux dans le rendu. En
TLS 1.3 les certificats circulent chiffrés ; ils se lisent par la sonde.

## Wi-Fi

`scan_configs.py` lit `wpa_key_mgmt`, `sae_groups` et les chiffrements de `hostapd.conf` et
`wpa_supplicant.conf`. WPA3 (SAE) repose sur un échange sur courbe elliptique, P-256 par défaut :
il n'existe pas de mode post-quantique normalisé pour le Wi-Fi. La marge de manœuvre est le groupe
(`sae_groups=20` pour P-384, mode « 192 bits ») et le chiffrement (GCMP-256). En mode entreprise
(EAP), l'authentification repose sur des certificats : les inventorier avec `crypto-inventory-pki`.
La protection de bout en bout vient alors de la couche au-dessus (TLS hybride, VPN).

## SSH

`probe_ssh.py` lit ce que le serveur *annonce*. L'ordre de la liste est l'ordre de préférence du
serveur, mais c'est le premier algorithme de la liste du *client* que le serveur connaît qui est
retenu. Un serveur qui annonce `mlkem768x25519-sha256` en tête et `curve25519-sha256` ensuite reste
classique pour tout client ancien.

Les clés d'hôte annoncées (`ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-512`) sont de
l'authentification : leur risque est la falsification de l'identité du serveur, pas la
confidentialité du trafic passé. La taille d'une clé d'hôte RSA n'est pas dans l'annonce : la lire sur
le fichier `.pub` avec `crypto-inventory-pki`.

## Ce que les sondes ne couvrent pas

| Surface | Comment faire |
| --- | --- |
| IPsec / IKEv2 | Pas de sonde. Lire la configuration (`scan_configs.py` reconnaît les propositions strongSwan) ; un échange hybride IKEv2 s'écrit avec un échange additionnel (RFC 9370), par exemple `x25519-ke1_mlkem768`. |
| Bases de données, bus de messages | Essayer `--starttls postgres` ou `mysql` ; sinon TLS direct sur le port. Vérifier aussi si TLS est seulement activé. |
| TLS mutuel | La sonde ne présente pas de certificat client ; si le serveur l'exige après la poignée de main, les groupes sont quand même mesurés. Inventorier les certificats clients avec `crypto-inventory-pki`. |
| QUIC / HTTP/3 | Non sondé ni lu dans les captures. Même bibliothèque TLS que le serveur en général, mais à vérifier à part. |
| WireGuard | Courbe 25519 fixe, pas de négociation ; l'inscrire à la main à l'inventaire. |

## Outils complémentaires

Utiles pour une contre-vérification ou un grand nombre d'hôtes ; versions relevées le 2026-12-03 par
recherche documentaire, non exécutées pour écrire cette skill.

| Outil | Apport | Sortie |
| --- | --- | --- |
| testssl.sh 3.2.5 | groupes ML-KEM hybrides depuis la 3.2.0 ; dépend de l'OpenSSL local | `--jsonfile` |
| sslyze 7.0.0 | `--supported_groups` énumère X25519MLKEM768 (depuis la 7.0.0) ; licence AGPL | `--json_out` |
| ssh-audit 3.9.0 | reconnaît `mlkem768x25519-sha256`, avertit sur tout échange non post-quantique | `-j` |
| pqcscan 0.8.0 | TLS et SSH, vérifie le support post-quantique réel | JSON |

nmap `ssl-enum-ciphers` peut manquer TLS 1.2 sur un serveur hybride (défaut signalé sur la 7.99).
