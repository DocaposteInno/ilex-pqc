---
name: crypto-inventory-code
description: Inventories the cryptography used in a source code repository - asymmetric (RSA, elliptic curves, Diffie-Hellman, EdDSA, post-quantum algorithms), symmetric ciphers and hash functions - with file, line, key size and curve, and writes a CycloneDX CBOM. Use whenever the user asks to audit a codebase for post-quantum readiness, quantum-vulnerable or weak cryptography, to find where RSA, ECDSA, P-256, Ed25519 or JWT RS256/ES256 are used, to build a cryptographic inventory or CBOM of a repository, or to prepare a PQC migration of an application, even if they only say "check our crypto".
---
# crypto-inventory-code

Produit l'inventaire cryptographique d'un dépôt : quel algorithme (asymétrique d'abord, mais aussi
chiffrement symétrique et hachage), avec quelle taille ou quelle courbe, pour quel usage, à quelle ligne. Le résultat est un CBOM (inventaire au format CycloneDX
1.7) que la skill `crypto-risk-report` classe ensuite par gravité. Cette skill inventorie ; elle ne juge
pas et ne corrige pas.

Les chemins `scripts/` et `references/` sont relatifs à ce dossier.

## Étapes

1. **Délimiter.** Noter le dépôt, sa branche et son commit. Demander quels dossiers sont hors périmètre
   s'il y en a.
2. **Lancer le scanner** (Python 3.9 ou plus, sans dépendance) :

   ```sh
   python3 scripts/scan_code.py <dépôt> --out inventaire-code.cbom.json
   ```

   Il écrit le CBOM et affiche un résumé JSON : constats par famille, par langage, par contexte
   (`prod`, `test`), et des `indices` (certificats, clés privées, TLS 1.3 absent, algorithme cité
   dans une liste de refus). Un fichier seul est accepté à la place du dossier.
   Le code tiers embarqué (`vendor/`, `node_modules/`) est ignoré ; `--include-vendored` l'ajoute.
   `--asymmetric-only` écarte le symétrique et le hachage, quand seul le risque quantique intéresse.
3. **Compléter avec un outil spécialisé si le langage s'y prête**, puis garder les deux fichiers :
   voir [references/outils-externes.md](references/outils-externes.md) (CBOMkit pour Java et Python,
   cdxgen pour JavaScript et les magasins de clés Java). Ces outils suivent les appels dans le code,
   ce que des expressions régulières ne font pas. Si aucun n'est installé ni installable, continuer
   sans eux et l'écrire dans les limites du rendu : le scanner seul reste un inventaire valable.
4. **Relire les constats à faible certitude.** Le scanner lit ligne par ligne ; ouvrir le fichier pour :
   - chaque constat sans taille ni courbe (`RSA`, `EC`, `ECDSA` seuls) : chercher la valeur dans une
     constante, une configuration ou un paramètre, et la noter ;
   - chaque `UNKNOWN-…` : identifier l'algorithme ;
   - les algorithmes choisis à l'exécution (nom lu dans une variable ou un fichier) : le scanner ne les
     voit pas. Chercher `getInstance(`, `algorithm=`, `alg:` suivis d'une variable.
5. **Qualifier l'usage** des constats qui pèseront dans le rapport : signature émise ou seulement
   vérifiée, clé de longue durée ou éphémère, donnée dont la confidentialité doit durer. Une
   vérification de signatures anciennes ne se supprime pas : la marquer « vérification seule ».
6. **Traiter les indices** : un certificat ou une clé dans le dépôt relève de `crypto-inventory-pki` ;
   une clé privée versionnée se signale à part, c'est un incident distinct. Le résumé liste dans
   `fichiers_de_clés_et_certificats` tous les fichiers de ce type (`.key`, `.crt`, `.p12`, `.jks`…),
   y compris les binaires que le script ne lit pas.
7. **Rendre** : le chemin du CBOM, le tableau des familles trouvées, les relectures de l'étape 4, et
   ce qui n'est pas couvert (voir ci-dessous). Proposer `crypto-risk-report` pour le classement.

## Ce que le scanner couvre

| Langage ou format | Couverture |
| --- | --- |
| Java, Kotlin, Scala (JCA, Bouncy Castle) | génération de clés, signature, accord de clés, RSA en chiffrement, KEM |
| Python (`cryptography`, PyCryptodome, paramiko) | idem |
| Go (bibliothèque standard, `x/crypto`) | idem, et les groupes de `crypto/tls` |
| C#, VB, F# | `RSA`, `ECDsa`, `ECDiffieHellman`, `DSA`, classes post-quantiques |
| JavaScript, TypeScript (`node:crypto`, WebCrypto) | idem |
| C, C++, Objective-C (OpenSSL, libsodium, mbedTLS) | idem, et les listes de groupes TLS |
| Rust (`rsa`, `p256`, `ring`, `rustls`, `Cargo.toml`) | présence des crates et appels principaux |
| Tout fichier texte | `alg` JWT, URI XMLDSig, JWK, clés publiques SSH, en-têtes PEM |
| Configurations dans le dépôt | nginx, Apache, HAProxy, Envoy, OpenSSH, strongSwan, JVM, `openssl.cnf`, Wi-Fi (`hostapd`, `wpa_supplicant`) |

Les règles sont dans `scripts/rules_code.py` et `scripts/rules_config.py` : y ajouter une ligne pour
une API interne ou une bibliothèque maison, puis relancer.

## Limites à écrire dans le rendu

- Swift, PHP, Ruby, Dart et le Kotlin natif n'ont que les règles génériques.
- Les binaires, les dépendances compilées et la cryptographie faite par une bibliothèque tierce
  (un client HTTP, un pilote de base de données) ne sont pas vus : seul l'appel direct l'est.
- Symétrique et hachage sont relevés là où l'algorithme est nommé (AES, 3DES, MD5, SHA-1, SHA-2) ; la
  taille d'une clé AES est rarement écrite près de l'appel et sort souvent « à relever ». Le mode
  ECB est relevé (`AES-ECB`, ou `ECB` seul quand le chiffrement n'est pas sur la même ligne) ; un CBC
  sans contrôle d'intégrité ne se voit pas dans le texte.
- Un JWT symétrique (HS256) sort comme un hachage SHA-256 : c'est un HMAC à secret partagé, sans
  enjeu quantique mais à connaître. Un algorithme cité sur une ligne qui parle de refus ou
  d'exclusion (`const refused = ['RS256', 'none']`) devient un indice, pas un constat : le relire.
- Un nom qui porte un hachage cassé (`SHA1withRSA`, `diffie-hellman-group14-sha1`, `ssh-rsa`) donne
  deux constats : l'algorithme asymétrique et SHA-1 ou MD5.
- Un inventaire de code dit ce que le programme *peut* faire, pas ce que le serveur négocie réellement :
  pour cela, `crypto-audit-host`.

## Pièges

- Une fonction de hachage n'a pas le même enjeu selon l'usage : SHA-1 dans une signature est une
  faille, dans une somme de contrôle de cache non. Qualifier l'usage avant de conclure.
- Un fichier de test qui génère du RSA 1024 n'est pas une faille de production : le scanner le marque
  `test`, le garder séparé.
- `jwt-alg` repère la chaîne `"RS256"` où qu'elle soit, y compris dans une liste d'algorithmes
  *refusés*. Lire la ligne avant de conclure.
- Ne jamais recopier le contenu d'une clé privée dans le rendu : citer le fichier et la ligne.
