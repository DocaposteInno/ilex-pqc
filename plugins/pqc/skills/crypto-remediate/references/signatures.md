# Signatures, certificats et données déjà protégées

Catégories C (côté infrastructure), D et E. Ici, la correction est un plan, rarement un réglage.

## Pourquoi c'est différent de l'échange de clés

Un échange de clés hybride se négocie : un client qui ne le connaît pas retombe sur le classique. Une
signature ne se négocie pas : celui qui vérifie doit connaître l'algorithme, et il vérifiera parfois
dans dix ans. Changer une clé de signature engage donc tous les vérificateurs.

## C. Renforcer une clé classique en attendant

| Actif | Marche à suivre |
| --- | --- |
| Certificat de serveur TLS | au renouvellement, clé P-384 ou RSA 3072 ; aucune action côté client |
| Certificat client, mTLS | idem, en vérifiant que l'autorité et le serveur acceptent la nouvelle taille |
| Clé d'hôte SSH | générer la nouvelle clé, la servir *en plus* de l'ancienne, diffuser l'empreinte (`known_hosts`, `UpdateHostKeys`), retirer l'ancienne ensuite |
| Clé d'utilisateur SSH | ajouter la nouvelle clé publique dans `authorized_keys`, puis retirer l'ancienne |
| Autorité de certification interne | nouvelle autorité à côté de l'ancienne, diffusion de l'ancre, émission progressive ; jamais de remplacement sur place |

Le choix de la cible dépend du référentiel suivi : P-384 et RSA 3072 sont la solution d'attente de
l'avis NSA de décembre 2026 (CNSA 1.0), sa cible étant ML-DSA-87 ; l'ETSI impose 3 000 bits au moins pour RSA en 2027 dans les services de
confiance.

## D. Passer à une signature post-quantique

À faire seulement là où l'on contrôle celui qui signe *et* tous ceux qui vérifient.

| Usage | État au 2026-12-03 | Conseil |
| --- | --- | --- |
| PKI interne (mTLS entre services, signature d'artefacts) | certificats ML-DSA standardisés (RFC 9881) ; émission et lecture vérifiées avec OpenSSL 3.5 ; nginx 1.29 sert un certificat ML-DSA-65 | pilote possible, après avoir vérifié chaque client |
| Racines et clés de très longue durée | SLH-DSA (fondé sur le hachage) pour ne pas dépendre des réseaux euclidiens | à planifier pour les nouvelles racines |
| Web public | pas de certificat post-quantique dans les magasins des navigateurs | rien à faire côté serveur ; suivre l'évolution |
| Signature électronique qualifiée, cachets | profils hybrides définis par ETSI TS 119 312 V2.1.1, mais la bibliothèque de validation DSS (6.5.1) ne connaît ni ML-DSA ni SLH-DSA | ne pas industrialiser avant qu'un validateur de référence sache vérifier |
| Signature à état (LMS, XMSS) | sûre seulement avec gestion d'état en HSM | réserver au micrologiciel et aux racines |

Tailles à prévoir : une signature ML-DSA-65 pèse environ 3,3 ko, une clé publique environ 2 ko ;
SLH-DSA de 8 à 50 ko par signature. Vérifier les limites des formats et des bases qui les stockent.

Quel jeu de paramètres choisir :

| Besoin | Choix le plus solide | Pourquoi |
| --- | --- | --- |
| Racine, ancre de très longue durée, horodatage d'archive | SLH-DSA, niveau 5 (`SLH-DSA-SHA2-256s`) | sécurité ramenée à celle d'une fonction de hachage, indépendante des réseaux euclidiens |
| Signature courante de longue durée | ML-DSA-87 | niveau le plus haut de FIPS 204 ; exigé par CNSA 2.0 |
| Signature courante | ML-DSA-65 au minimum | ML-DSA-44 est déconseillé par le BSI et absent des combinaisons de l'ETSI |

Ne pas utiliser en production FN-DSA (Falcon), HQC ni les candidats du NIST : aucun n'est publié en
version finale.

HashML-DSA est interdit par l'ETSI pour les services de confiance : utiliser ML-DSA pur.

## E. Données déjà signées ou chiffrées

Aucun réglage ne protège rétroactivement ce qui existe.

- **Données chiffrées captées ou stockées** avec un échange classique : elles restent exposées au
  déchiffrement futur. Les seules actions sont de limiter ce qui circule encore, et de rechiffrer les
  données au repos dont la clé est enveloppée par de l'asymétrique classique.
- **Documents et archives signés** : une signature classique ne devient pas fausse, elle devient
  *contestable* le jour où l'algorithme est cassable, sauf si une preuve plus forte l'a scellée
  avant. La parade est le ré-horodatage d'archive (PAdES-LTA, XAdES-A, CAdES-A, ou enregistrements de
  preuve RFC 4998) avec un jeton d'horodatage post-quantique, appliqué par lots au moyen d'arbres de
  hachage.
- Dès maintenant, sans attendre : conserver les données de validation (certificats, listes de
  révocation, réponses OCSP) avec les documents, et utiliser SHA-384 ou plus pour les nouveaux
  scellements.

Le rendu, pour ces catégories, est un plan : volumes par algorithme et par durée de conservation,
dépendances (unité d'horodatage post-quantique, validateur), et ordre des lots.
