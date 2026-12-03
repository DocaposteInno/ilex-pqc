# Historique

## 0.1.1 (2026-12-03)

Corrections issues d'une recette de la version 0.1.0 sur un banc d'essai.

- Capture réseau : les sessions TLS 1.3 passées par un HelloRetryRequest (client hybride face à un
  serveur classique) sont lues ; les réponses illisibles sont comptées dans `sessions_non_lues`.
- Inventaire du code : les fichiers `.key`, `.crt`, `.cer`, `.p8` sont lus, tous les fichiers de clés
  et de certificats sont listés dans le résumé, le mode ECB donne un indice, un fichier seul est accepté.
- Configurations : un retrait OpenSSH (`KexAlgorithms -…`) ou OpenSSL (`-groupe`, `!suite`) n'est plus
  compté comme une présence ; `ssl_conf_command Groups`, les suites TLS 1.2 (`ssl_ciphers`,
  `SSLCipherSuite`, HAProxy) et le chiffrement des propositions strongSwan sont lus.
- Rapport : rattachement au registre par mot entier (`:22` ne capte plus `:2222`), section « Certificats
  échus », doublons d'un même fichier vu depuis deux racines retirés, erreurs de fichier en clair,
  avertissement quand aucun actif n'est lu, hachage conservé pour un nom comme `SHA1withRSA`.
- Table de gravité 2026-12-03.1 : sous le profil `alerte-2026-12`, un hybride fondé sur ML-KEM-768 sort
  `faible` (sous la cible ML-KEM-1024) et non plus `conforme` ; mentions de lecture des sources reformulées.
- Comparaison avant/après : les serveurs d'un même hôte ne sont plus fusionnés (le port est conservé),
  le code de retour est expliqué dans la sortie.
- Remédiation : la référence précise que le groupe obtenu dépend d'abord de l'ordre du client (mesuré
  avec OpenSSL 3.5.7).

## 0.1.0 (2026-12-03)

- Création de la marketplace (modèle `agent-capabilities-template` 0.1.8).
- Plugin `pqc` 0.1.0 : skills `crypto-inventory-code`, `crypto-audit-host`, `crypto-inventory-pki`,
  `crypto-risk-report` et `crypto-remediate` ; table de gravité datée du 2026-12-03, alignée sur les six
  actions de l'avis NSA PP-26-4956 (inventaire avec fiches par système, symétrique et hachage, Wi-Fi
  et identités, détection passive dans une capture réseau).
- Tests des scripts (`tests/`, workflow `pqc-tests`).
- Bannière animée du README (« le treillis »).
