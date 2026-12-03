# Corriger un constat dans le code

Catégories B et C côté application. Les versions citées sont des repères relevés le 2026-12-03 dans
des notes de version et des sources secondaires ; **aucun extrait n'a été compilé pour écrire cette
skill**. Avant de modifier : lire la documentation de la version réellement utilisée, puis prouver
par les tests du projet et par `crypto-inventory-code` relancé.

## Démarche commune

1. **Trouver où l'algorithme est décidé.** Souvent ailleurs que là où il est utilisé : constante,
   fichier de configuration, valeur par défaut de la bibliothèque.
2. **Sortir le choix du code** s'il y est figé : nom d'algorithme, taille et courbe dans la
   configuration, identifiant d'algorithme écrit à côté de chaque donnée signée ou chiffrée. C'est ce
   qui rendra le changement suivant facile, et c'est souvent la vraie correction.
3. **Changer l'émission, garder la vérification** : le code doit continuer d'accepter les anciennes
   signatures et clés pendant leur durée de vie.
4. **Tester** : un test qui échange une clé ou signe et vérifie avec le nouvel algorithme, et un test
   qui vérifie encore une donnée produite avec l'ancien.

## TLS dans l'application (catégorie B)

Le plus souvent, il suffit de **ne pas restreindre** les groupes : les bibliothèques récentes
proposent l'hybride par défaut, et c'est une liste figée dans le code qui l'enlève.

| Plateforme | Repère | À faire |
| --- | --- | --- |
| Go | `crypto/tls` propose `X25519MLKEM768` par défaut depuis Go 1.24 | supprimer un `CurvePreferences` restrictif, ou y mettre `tls.X25519MLKEM768` en tête |
| Java | TLS hybride prévu par la JEP 527 ; ML-KEM et ML-DSA dans le JDK 24 (JEP 496, 497) | vérifier la version du JDK ; régler `jdk.tls.namedGroups` |
| .NET | classes `MLKem`, `MLDsa`, `SlhDsa` en .NET 10 ; TLS délégué au système (OpenSSL 3.5 sous Linux) | mettre à jour le système hôte plutôt que le code |
| Node.js | dépend de l'OpenSSL embarqué | option `ecdhCurve` : `'X25519MLKEM768:X25519'` si la version le connaît |
| Python | module `ssl` : dépend de l'OpenSSL lié à l'interpréteur | ne pas appeler `set_ecdh_curve` avec une seule courbe classique |
| Rust | `rustls` avec le fournisseur `aws-lc-rs` | activer le groupe `X25519MLKEM768` du fournisseur |
| C / C++ | OpenSSL 3.5 | `SSL_CTX_set1_groups_list(ctx, "SecP384r1MLKEM1024:X25519MLKEM768:secp384r1")` |

Choix du groupe : `SecP384r1MLKEM1024` quand les deux extrémités le connaissent, `X25519MLKEM768`
sinon (voir « TLS : principe » dans [serveurs.md](serveurs.md)). Plusieurs bibliothèques ne proposent
encore que le second.

Preuve : `crypto-audit-host` sur le service lancé, pas seulement la lecture du code.

## Tailles et courbes (catégorie C)

Changer une taille de clé se fait au renouvellement de la clé, pas dans le code seul.

| Constat | Cible de transition | Attention |
| --- | --- | --- |
| RSA 2048 généré dans le code | 3 072 bits ou plus | temps de génération et taille des signatures ; les clés existantes ne changent pas |
| ECDSA P-256, `ES256` | P-384, `ES384` | tous les vérificateurs doivent connaître la nouvelle clé publique avant la bascule : publier les deux clés (JWKS à deux entrées), basculer l'émission, retirer l'ancienne après expiration des jetons |
| Ed25519 | selon le référentiel suivi : P-384, ou attendre la signature post-quantique | Ed25519 n'a pas de variante plus grande répandue (Ed448 est peu supporté) |
| DH de moins de 3 072 bits | groupe de 3 072 bits ou plus, ou échange hybride | |

Pour les jetons (JWT), la rotation suit toujours le même ordre : publier la nouvelle clé, attendre
que les vérificateurs l'aient chargée, émettre avec elle, retirer l'ancienne quand le dernier jeton
ancien a expiré.

## Symétrique et hachage (catégorie F)

| Constat | Cible | Attention |
| --- | --- | --- |
| DES, 3DES, RC4 | AES-256-GCM | à retirer, quel que soit le référentiel |
| MD5, SHA-1 dans une signature, un scellement ou une dérivation de clé | SHA-384 | les signatures existantes restent à vérifier avec l'ancien condensat |
| AES-128 | AES-256 | écart à la cible CNSA 2.0, pas une faiblesse connue ; à traiter au fil de l'eau. Les données déjà chiffrées ne changent pas sans rechiffrement |
| SHA-256 | SHA-384 ou SHA-512 | idem ; un condensat stocké ou signé ne se convertit pas, il se recalcule |

Dans une configuration TLS ou SSH, placer les suites AES-256 et ChaCha20 en tête puis retirer
AES-128 quand les clients le permettent ; la sonde de `crypto-audit-host` dit si AES-128 est encore
accepté.

## Appels directs à remplacer par un KEM

Un accord de clés ECDH écrit à la main (`KeyAgreement`, `ECDH`, `crypto_kx`) se remplace par un
mécanisme hybride : un secret ECDH et un secret ML-KEM, combinés par une fonction de dérivation.
Ne pas inventer la combinaison : utiliser une construction normalisée fournie par la bibliothèque
(HPKE avec un KEM hybride, ou le KEM hybride de la plateforme). Si la plateforme n'en fournit pas,
rendre ce constat comme « bloqué par la plateforme » avec la version qui le débloque, plutôt que
d'assembler les primitives soi-même.
