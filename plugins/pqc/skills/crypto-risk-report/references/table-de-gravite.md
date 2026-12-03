# Table de gravité : contenu, sources et révision

À lire à l'étape 4. La table est le fichier `data/severity.json` ; ce document dit comment la lire et
la tenir à jour. Version décrite : 2026-12-03.1.

## Sommaire

- [Niveaux](#niveaux)
- [Ce que chaque profil affirme](#ce-que-chaque-profil-affirme)
- [Ce qui a été vérifié et ce qui ne l'a pas été](#ce-qui-a-été-vérifié-et-ce-qui-ne-la-pas-été)
- [Réviser la table](#réviser-la-table)

## Niveaux

| Niveau | Sens |
| --- | --- |
| critique | cassé ou hors de toute recommandation en vigueur : à remplacer sans attendre |
| élevé | exposé à une menace identifiée, immédiate (capture pour déchiffrement ultérieur) ou plausible (alerte) |
| à qualifier | algorithme non reconnu ou non couvert : aucune conclusion possible |
| moyen | à migrer dans le calendrier, ou information manquante (taille, courbe) |
| faible | accepté en transition, ou réglage perfectible |
| conforme | post-quantique ou hybride standardisé |

Un actif reçoit le niveau le plus élevé parmi les profils choisis ; la première règle qui s'applique
dans un profil l'emporte, donc l'ordre des règles compte.

## Ce que chaque profil affirme

**socle.** RSA et Diffie-Hellman de moins de 2 048 bits, courbes de moins de 224 bits, certificats
signés en SHA-1 ou MD5, DSA, chiffrements DES, 3DES et RC4, usages de MD5 et SHA-1 (à qualifier), algorithmes post-quantiques retirés ou pré-standard (Kyber, Dilithium,
Falcon/FN-DSA, HQC, HAWK).

**alerte-2026-12.** L'avis NSA PP-26-4956 (décembre 2026, lu en entier) demande six actions :
inventorier, passer TLS en 1.3 avec un profil approuvé, monter des autorités et des racines
post-quantiques, remplacer certificats et signatures de code, mettre à jour logiciels et
micrologiciels, isoler et surveiller ce qui ne peut pas migrer.

- Il demande de relever, pour chaque système, les algorithmes d'établissement de clé, de signature et
  de certificat, « particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g.,
  DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman
  groups, pairing-based cryptography) ». C'est un contrôle de conformité à ces deux suites.
- Cible (tableau I, CNSA 2.0) : ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 ou 512 ; LMS et XMSS pour
  signer logiciels et micrologiciels.
- Solution d'attente (tableau II, CNSA 1.0) : ECDH et ECDSA sur P-384, RSA et Diffie-Hellman d'au
  moins 3 072 bits. Racines : RSA 3K ou P-384, 2K seulement pour l'existant.
- TLS : « Enabling PQC settings where available; otherwise configure to the strongest approved
  classical options », hybride selon la RFC 10024 si besoin, retrait des courbes plus faibles et des
  groupes DH dépréciés. Après mise à niveau : « Do not leave non-PQC defaults in place. »

Il ne dit d'aucun algorithme qu'il est cassé et ne décrit aucune attaque ; son motif n'est pas
public. La déclaration commune ONCD/NSA/CISA du 2 décembre parle de découvertes qui ne présentent
pas « an immediate and widespread threat ». La lecture selon laquelle les courbes de 256 bits
seraient affaiblies est celle d'un analyste : le texte n'en dit rien et ne distingue pas les courbes
par taille. Le profil classe donc `élevé` EdDSA, DSA, les couplages et toute courbe autre que P-384
et P-521, au titre de « à repérer en priorité », et `faible` le post-quantique en dessous de la
cible. Écrire dans un rapport « non approuvé CNSA », jamais « compromis ».

Le profil applique aussi le volet symétrique du tableau I : AES en dessous de 256 bits et condensats
de moins de 384 bits sortent `faible`. Ce sont des écarts à la cible de l'avis, pas des faiblesses
connues : AES-128 et SHA-256 restent sûrs aujourd'hui.

**quantique.** Tout asymétrique classique est à migrer. Échange de clés et chiffrement sont `élevé`
dès aujourd'hui, parce que le trafic capté maintenant sera déchiffrable plus tard. Les signatures sont
`moyen`, sauf les clés de longue durée (autorités, signature de code, horodatage), `élevé`. Jalons
européens : cas à haut risque fin 2030, le reste fin 2035. L'ANSSI et le BSI recommandent l'hybride
pendant la transition, sauf pour les signatures fondées sur le hachage ; côté ANSSI, ces
recommandations n'ont pas de caractère d'obligation réglementaire.

**eidas.** ETSI TS 119 312 V2.1.1 (juin 2026) :

| Règle | Statut dans le texte |
| --- | --- |
| RSA de 1 900 à 2 999 bits : aucun nouveau certificat après le 2026-12-31, validité au plus tard le 2028-12-31, pas de recertification de la même biclé | normatif (tableau 6). L'annexe D, informative, donne une autre date (« < 2026-01-01 ») : le tableau 6 prime, et l'écart se fait trancher par l'organe de contrôle |
| HashML-DSA interdit | normatif (6.2.2.5) |
| Signature classique à hybrider ou remplacer quand une protection contre le quantique est requise | normatif sous condition (6.2.2.1) ; « au-delà de 2030 » y est un exemple, pas un seuil |
| Hybride : les deux signatures doivent être valides | normatif (6.4.1) |
| Horodatage : SLH-DSA, XMSS ou LMS ; PQC pour l'archivage de plus de 20 ans | annexe A, informative |

Aujourd'hui, la bibliothèque de validation DSS de la Commission européenne (6.5.1) ne connaît ni ML-DSA
ni SLH-DSA : un profil de signature hybride ne peut pas encore être validé par l'outil de référence.

## Ce qui a été vérifié et ce qui ne l'a pas été

Le champ `read` de chaque source, dans `data/severity.json`, dit comment elle a été lue. À la version
2026-12-03 :

- lus dans le texte : ETSI TS 119 312 V2.1.1, BSI TR-02102-1 2026-01, feuille de route PQC de l'UE,
  déclaration commune ONCD/NSA/CISA, RFC 10024 ;
- lus dans le texte, en plus : la déclaration du CIRG du 30/11/2026 et l'avis NSA PP-26-4956 en
  entier ;
- connues par des sources secondaires : les dates de NIST IR 8547 final ;
- non relu pour cette version : NIST SP 800-131A (socle).

Reprendre ces réserves dans le rapport.

## Réviser la table

Réviser quand une source primaire paraît ou change : portée de l'avis NSA, avis de l'ANSSI, du BSI ou
du NIST, nouvelle version de TS 119 312, publication de FIPS 206 ou 207.

1. Modifier la règle dans `data/severity.json` : `match`, `level`, `why`, `action`, `normative`.
2. Mettre à jour la source (`label`, `url`, `read`) et la `confidence` du profil.
3. Changer `version` (date du jour).
4. Relancer `assess.py` sur un inventaire connu et comparer les niveaux.

Critères utilisables dans `match` : `family`, `family_classical`, `param`, `param_not`, `param_re`,
`usage`, `kind`, `bits_lt`, `bits_le`, `bits_ge`, `bits_unknown`, `sig_hash`, `self_signed`,
`long_lived`, `eku`, `not_after_gt`. Familles particulières : `SYM` (chiffrement symétrique, taille de
clé dans `bits`) et `HASH` (condensat, taille dans `bits`). Un critère inconnu arrête le script avec un message.

Pour un besoin local (politique interne plus stricte, autre référentiel), ajouter un profil plutôt que
de modifier les profils fournis, et le passer par `--profiles`.
