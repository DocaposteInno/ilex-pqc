# Historique

## 0.1.2 (2026-12-09)

Aucun plugin ne change : `pqc` reste en 0.1.1.

Modèle 0.1.9 : la skill d'administration `ajouter-capacite` porte `metadata.internal: true` et n'est plus
installée avec les plugins par `npx skills add`. Un projet qui l'a déjà reçue la retire par
`npx skills remove ajouter-capacite`.

## 0.1.1 (2026-12-03)

Corrections issues d'une recette de la version 0.1.0 sur un banc d'essai.

- Capture réseau : les sessions TLS 1.3 passées par un HelloRetryRequest (client hybride face à un
  serveur classique) sont lues ; les réponses illisibles sont comptées dans `sessions_non_lues`.
- Inventaire du code : les fichiers `.key`, `.crt`, `.cer`, `.p8` sont lus, tous les fichiers de clés
  et de certificats sont listés dans le résumé, le mode ECB donne un indice, un fichier seul est accepté.
- Configurations : un retrait OpenSSH (`KexAlgorithms -…`) ou OpenSSL (`-groupe`, `!suite`) n'est plus
  compté comme une présence ; `ssl_conf_command Groups` et les suites TLS 1.2 (`ssl_ciphers`,
  `SSLCipherSuite`, HAProxy, stunnel) sont lus ; une proposition strongSwan est découpée en
  chiffrement, hachage et groupe.
- Rapport : rattachement au registre par mot entier (`:22` ne capte plus `:2222`), section « Certificats
  échus », doublons d'un même fichier vu depuis deux racines retirés, erreurs de fichier en clair,
  avertissement quand aucun actif n'est lu, hachage conservé pour un nom comme `SHA1withRSA`.
- Table de gravité 2026-12-03.1 : sous le profil `alerte-2026-12`, un hybride fondé sur ML-KEM-768 sort
  `faible` (sous la cible ML-KEM-1024) et non plus `conforme` ; mentions de lecture des sources reformulées.
- Comparaison avant/après : les serveurs d'un même hôte ne sont plus fusionnés (le port est conservé),
  le code de retour est expliqué dans la sortie.
- Remédiation : la référence précise que le groupe obtenu dépend d'abord de l'ordre du client (mesuré
  avec OpenSSL 3.5.7).
- Format du CBOM, changement visible pour qui relit les fichiers : CycloneDX 1.7 natif, validé contre
  le schéma officiel. Un certificat est nommé par son sujet et relié à sa clé publique et à
  l'algorithme qui l'a signé ; une clé est un `related-crypto-material`. Les inventaires de la 0.1.0
  restent lisibles par `assess.py`.
- Identité des clés : une clé est identifiée par l'empreinte de sa partie publique. Deux clés de même
  taille ne sont plus fondues, la même clé vue en PEM, en SSH et dans un JWKS n'en fait qu'une, et le
  résumé relie chaque clé privée à son certificat (RSA, EC, Ed25519, OpenSSH).
- Certificats et clés : hachage des signatures RSA-PSS lu, certificats échus listés, compteurs
  « distincts » et « exemplaires » séparés, PKCS#12 lus avec `--p12-password-env` (certificats seuls).
- Hachage cassé conservé quand un nom le porte (`SHA1withRSA`, `ssh-rsa`,
  `diffie-hellman-group14-sha1`) ; mode ECB classé élevé (`socle-mode-ecb`) ; JWT HS256 relevé ; un
  algorithme cité dans une liste de refus devient un indice.
- Sondes : `probe_ssh.py` donne un verdict d'authentification et ne reste plus en attente sur un port
  qui ne parle pas SSH ; `probe_tls.py` résume l'erreur OpenSSL en une phrase.
- Comparaison : un changement de dossier racine entre les deux mesures est reconnu et signalé
  (`--keep-paths` pour l'éviter).
- Une capture d'exemple est livrée (`crypto-audit-host/assets/exemple.pcap`). Tests exécutés sous
  Python 3.9 et 3.12.

## 0.1.0 (2026-12-03)

- Création de la marketplace (modèle `agent-capabilities-template` 0.1.8).
- Plugin `pqc` 0.1.0 : skills `crypto-inventory-code`, `crypto-audit-host`, `crypto-inventory-pki`,
  `crypto-risk-report` et `crypto-remediate` ; table de gravité datée du 2026-12-03, alignée sur les six
  actions de l'avis NSA PP-26-4956 (inventaire avec fiches par système, symétrique et hachage, Wi-Fi
  et identités, détection passive dans une capture réseau).
- Tests des scripts (`tests/`, workflow `pqc-tests`).
- Bannière animée du README (« le treillis »).
