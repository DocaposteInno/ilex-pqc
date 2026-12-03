---
name: crypto-inventory-pki
description: Inventories certificates, keys and keystores - X.509 certificates (PEM, DER, including ML-DSA and SLH-DSA), private and public keys, SSH keys, JWKS, SAML metadata and other identity credentials, Java keystores, HSM object listings from pkcs11-tool, and the contents of container images - reporting each key's algorithm, size or curve, validity dates, CA and usage flags, and writes a CycloneDX CBOM. Use whenever the user asks which certificates or keys are RSA, ECDSA, P-256 or Ed25519, wants a PKI, CA, keystore, HSM or container image checked for post-quantum readiness or weak keys, or needs certificate expiry and key sizes checked against eIDAS / ETSI TS 119 312 deadlines.
---
# crypto-inventory-pki

Lit les certificats, les clés et les magasins de clés d'un dossier, et dit pour chacun : algorithme,
taille ou courbe, dates de validité, autorité ou non, usages étendus. Le résultat est un CBOM
(inventaire CycloneDX 1.7) que `crypto-risk-report` classe ensuite.

Le script ne dépend pas de la version d'OpenSSL installée : il lit lui-même les certificats, y compris
ML-DSA et SLH-DSA. Il n'écrit jamais la valeur d'une clé privée, seulement son type et sa taille.

Les chemins `scripts/` et `references/` sont relatifs à ce dossier. Python 3.9 ou plus, sans dépendance.

## Étapes

1. **Rassembler les sources** dans un dossier de travail, selon ce qui est à inventorier. Les
   commandes d'export par source sont dans [references/sources.md](references/sources.md) : image de
   conteneur, magasin Java, PKCS#12, export d'autorité de certification, HSM, magasin du système.
2. **Lancer le scanner** :

   ```sh
   python3 scripts/scan_pki.py <dossier> --out inventaire-pki.cbom.json
   python3 scripts/scan_pki.py --pkcs11-listing hsm-partition1.txt --out inventaire-hsm.cbom.json
   ```

   Le résumé JSON distingue les certificats et les clés **distincts** de leurs **exemplaires** (le
   même certificat copié trois fois compte une fois), puis donne :
   - `signatures_des_certificats_distincts`, hachage compris (`RSA-SHA-1`, `RSA-PSS-SHA-384`) ;
   - `certificats_échus` : à sortir du plan de migration, ce sont des incidents ou des reliquats ;
   - `clés_privées_en_clair` : fichiers de clé privée non chiffrés, à signaler en tête du rendu,
     c'est un risque immédiat sans rapport avec le quantique ;
   - `certificats_dont_la_clé_privée_est_présente` et `clés_privées_sans_certificat` : le script
     relie une clé privée à son certificat par l'empreinte de sa partie publique ;
   - `clés_privées_non_reliées` : clés dont la partie publique n'est pas lisible dans le fichier
     (ML-DSA, SLH-DSA, Ed448), à rapprocher à la main ;
   - `non_lus` : ce que le script a vu sans pouvoir l'ouvrir.
3. **Traiter `non_lus`.** Un PKCS#12 se lit avec `--p12-password-env VARIABLE` : le script appelle
   `openssl pkcs12 -nokeys` et n'en sort que les certificats. Le mot de passe reste dans une variable
   d'environnement que l'utilisateur définit lui-même ; ne pas le demander dans la conversation.
   Une clé chiffrée garde son type illisible : le noter.
4. **Qualifier chaque autorité et chaque clé de longue durée** : à quoi sert-elle (TLS, signature de
   code, horodatage, signature de documents), qui en est responsable, quand sera-t-elle renouvelée. Le
   script relève `ca`, `eku` et `qualified` (déclaration de certificat qualifié eIDAS) ; le reste se
   demande.
5. **Rendre** : le chemin du CBOM, un tableau par famille de clé, les certificats qui expirent après
   une échéance qui compte pour le périmètre, et ce qui n'a pas pu être lu. Proposer
   `crypto-risk-report` ; ajouter le profil `eidas` pour un périmètre de services de confiance.

## Ce qui est lu

| Source | Ce qui en sort |
| --- | --- |
| Certificat PEM ou DER | clé (famille, taille, courbe), algorithme et hachage de la signature, validité, autorité, usages étendus, auto-signé |
| Clé publique, demande de certificat | famille, taille, courbe |
| Clé privée en clair (PKCS#8, RSA, EC, DSA, OpenSSH) | famille, taille ou courbe, empreinte de la partie publique ; jamais la valeur ni son haché |
| Clé privée chiffrée | signalée ; type connu seulement si l'en-tête le dit |
| `authorized_keys`, `known_hosts`, `.pub` | type, taille pour RSA |
| JWKS, JWK | `kty`, `crv`, taille du module RSA ; un champ `d` signale une clé privée |
| Métadonnées SAML, XML signé | les certificats `X509Certificate` embarqués |
| Magasin Java JKS ou JCEKS | les certificats (stockés en clair), sans mot de passe |
| Sortie de `pkcs11-tool -O` | type, taille ou courbe, usage, étiquette de chaque objet |
| PKCS#12 | certificats lus avec `--p12-password-env` (OpenSSL requis) ; signalé sinon |
| BKS | signalé, non ouvert |

## Format du CBOM

CycloneDX 1.7, validé contre le schéma officiel. Un certificat est un composant `certificate` nommé
par son sujet, avec empreinte, état (`active`, `deactivated` s'il est échu) et deux liens
`relatedCryptographicAssets` : sa clé publique et l'algorithme qui l'a signé. Une clé est un
composant `related-crypto-material` (`private-key` ou `public-key`), dont `id` est l'empreinte de la
partie publique : la même clé vue en PEM, en SSH et dans un JWKS est un seul composant. Les
composants créés seulement pour porter ces liens ont la propriété `ilex:pqc:derived` ;
`crypto-risk-report` les ignore.

## Pièges

- Un certificat a deux algorithmes : celui de sa clé, et celui avec lequel son émetteur l'a signé. Un
  certificat à clé P-384 signé par une autorité RSA 2048 dépend des deux.
- Un même certificat présent à dix endroits est un seul actif avec dix emplacements : le script
  regroupe les certificats par empreinte, et les clés par l'empreinte de leur partie publique. Deux
  clés RSA 2048 distinctes restent deux actifs. Une clé dont la partie publique est illisible est
  comptée par emplacement.
- Un OID inconnu donne `UNKNOWN-oid:…` et non « sûr ». Les certificats composites (deux algorithmes
  dans une clé) ont des OID encore en cours de normalisation : les identifier à la main.
- La présence d'une clé privée en clair dans un dépôt ou une image est un incident en soi, à signaler
  séparément de l'inventaire.
- Les données d'archives signées (PDF, XML signés, jetons d'horodatage) ne sont pas lues ici : seuls
  les certificats qui les ont signées le sont.
