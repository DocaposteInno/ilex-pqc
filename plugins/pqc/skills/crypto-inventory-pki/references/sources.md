# Rassembler les sources à inventorier

À lire à l'étape 1. Tout exporter vers un dossier de travail, puis lancer `scan_pki.py` dessus. Les
mots de passe se donnent par variable d'environnement ou saisie de l'utilisateur, jamais en clair dans
une commande rapportée.

## Image de conteneur

```sh
docker create --name pki-export <image> && docker export pki-export | tar -x -C ./image-fs && docker rm pki-export
python3 scripts/scan_pki.py ./image-fs --out inventaire-image.cbom.json
```

L'image contient le magasin d'autorités du système (`/etc/ssl/certs`) : plus de cent certificats de
racines publiques. Les traiter à part des certificats de l'application, en lançant le scanner sur les
dossiers applicatifs seulement, ou en filtrant sur l'emplacement.

## Serveur

Dossiers habituels : `/etc/ssl`, `/etc/pki`, `/etc/letsencrypt/live`, `/etc/ssh`, `/etc/nginx`,
`/etc/haproxy`, `/etc/ipsec.d`, `/etc/swanctl`, `~/.ssh`. Les directives `ssl_certificate` et
`HostKey` relevées par `crypto-audit-host` donnent les chemins exacts.

## Magasin Java

JKS et JCEKS : `scan_pki.py` lit les certificats directement. Pour un magasin PKCS#12 (format par
défaut depuis Java 9) :

```sh
keytool -list -rfc -keystore magasin.p12 -storepass:env STOREPASS > magasin.pem
```

## PKCS#12

```sh
openssl pkcs12 -in fichier.p12 -nokeys -passin env:P12PASS -out fichier-certs.pem
```

`-nokeys` n'exporte que les certificats. `scan_pki.py --p12-password-env P12PASS` lance cette même
commande sur chaque `.p12` et `.pfx` du dossier (avec `-legacy` en second essai pour les magasins
chiffrés en RC2 ou 3DES), sans écrire de fichier intermédiaire.

## Autorité de certification

Demander l'export de tous les certificats émis encore valides, au format PEM ou DER, et les profils
d'émission (algorithme, taille, durée). Selon le produit : rapport ou API d'EJBCA, `certutil -view`
pour AD CS, export de l'outil de gestion du cycle de vie. Les certificats publics se retrouvent aussi
dans les journaux de transparence (`crt.sh`).

## Identités et fédération

Les justificatifs d'identité sont des clés et des certificats comme les autres ; il faut seulement
aller les chercher.

| Source | Comment l'obtenir |
| --- | --- |
| Fournisseur d'identité OIDC | télécharger le document `/.well-known/openid-configuration`, puis le `jwks_uri` qu'il indique ; `scan_pki.py` lit le JWKS. Le champ `id_token_signing_alg_values_supported` donne les algorithmes de signature des jetons |
| Fédération SAML | enregistrer les métadonnées du fournisseur d'identité et de chaque fournisseur de service ; `scan_pki.py` lit les certificats `X509Certificate` |
| Cartes à puce, jetons FIDO, badges | par `pkcs11-tool -O` quand le support l'expose ; sinon relever à la main le type de clé des profils d'émission |
| Certificats d'utilisateurs et de machines | export de l'autorité qui les émet (section ci-dessus) |
| Kerberos, Active Directory | hors lecture automatique : relever les types de chiffrement autorisés et les modèles de certificats |

## HSM et jetons PKCS#11

```sh
pkcs11-tool --module <bibliothèque.so> --slot <n> --login -O > hsm-slot<n>.txt
python3 scripts/scan_pki.py --pkcs11-listing hsm-slot<n>.txt --out inventaire-hsm.cbom.json
```

Faire lancer la commande par l'exploitant du HSM : elle demande le code de la partition. Relever aussi
à la main ce que la liste ne dit pas : modèle et version du micrologiciel, mécanismes supportés
(`pkcs11-tool -M`), certification couvrant ou non les algorithmes post-quantiques, feuille de route
de l'éditeur. Le format de sortie a été vérifié sur SoftHSM ; un HSM matériel peut afficher des champs
en plus.

## KMS des fournisseurs de cloud

Pas de lecture automatique. Lister les clés avec l'outil du fournisseur et relever, pour chaque clé
asymétrique, la spécification (`RSA_2048`, `ECC_NIST_P256`, `ML_DSA_65`...) et l'usage. Reporter ces
lignes dans le rendu ; le format est libre.
