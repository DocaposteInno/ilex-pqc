---
name: crypto-risk-report
description: Merges cryptographic inventories (CycloneDX CBOM files from crypto-inventory-code, crypto-audit-host, crypto-inventory-pki, cdxgen or CBOMkit) and ranks every asset against a dated, sourced severity table - already-deprecated crypto, the December 2026 NSA advisory on elliptic curves, the quantum timeline (2030/2035), and eIDAS ETSI TS 119 312 - then writes a prioritized diagnostic report. Use whenever the user wants a post-quantum readiness report, a PQC migration priority list or backlog, a risk ranking of crypto findings, a compliance gap analysis against ANSSI, NIST, BSI or ETSI crypto requirements, or asks "what do we fix first" after a crypto audit.
---
# crypto-risk-report

Transforme des inventaires en diagnostic : chaque actif cryptographique reçoit un niveau, la règle qui
le justifie et sa source. Le classement est fait par un script, à partir d'une table de règles datée ;
la rédaction, les hypothèses et l'ordre de traitement restent à écrire.

Les chemins `scripts/`, `data/` et `references/` sont relatifs à ce dossier. Python 3.9 ou plus.

## Étapes

1. **Réunir les inventaires** : les fichiers `*.cbom.json` des skills `crypto-inventory-code`,
   `crypto-audit-host` et `crypto-inventory-pki`, ou ceux d'un autre outil au format CycloneDX. S'il
   n'y en a aucun, lancer d'abord la skill d'inventaire qui correspond à la cible.
2. **Choisir les profils** selon le périmètre, et le dire dans le rapport :

   | Profil | Quand |
   | --- | --- |
   | `socle` | toujours : ce qui est déprécié indépendamment du quantique |
   | `alerte-2026-12` | pour situer le périmètre par rapport à l'avis NSA de décembre 2026 (suites CNSA 2.0 et 1.0) |
   | `quantique` | toujours : confidentialité à long terme et signatures durables |
   | `eidas` | seulement pour un périmètre de services de confiance (signature, cachet, horodatage) |

3. **Écrire le registre des systèmes**, en partant de `assets/registre.exemple.json` : une entrée
   par système, avec son produit et sa version, son responsable, sa criticité (`haute`, `moyenne`,
   `basse`), son exposition et la durée pendant laquelle ses données doivent rester protégées.
   `match` liste des fragments d'emplacement (`hôte:port`, préfixe de chemin, nom d'inventaire) qui
   rattachent les constats au système. Un fragment doit apparaître en mot entier : `10.0.0.1:22` ne
   capte pas `10.0.0.1:2222` ; `path` est la voie proposée, reprise telle quelle dans la fiche
   (mise à niveau prévue, solution d'attente, isolement). Remplir ce que l'on sait, demander le reste à l'utilisateur ;
   un champ vide sort « à relever » dans le rapport, ce qui vaut mieux qu'une valeur supposée.
4. **Classer** :

   ```sh
   python3 scripts/assess.py inventaire-*.cbom.json --registry registre.json --out-dir rapport-crypto \
     --profiles socle,alerte-2026-12,quantique
   ```

   Sans registre, le rapport sort sans fiches par système. Sorties : `rapport.md` (tableaux calculés et passages « À rédiger »), `rapport.json` (tout le
   détail), `inventaire.cbom.json` (inventaire fusionné, annoté du niveau).
   Dans `rapport.json` et dans le CBOM, les niveaux sont en anglais (`critical`, `high`, `medium`,
   `low`, `ok`, `unknown`) ; `rapport.md` les affiche en français (critique, élevé, moyen, faible,
   conforme, à qualifier). Une clé apparaît avec le début de son empreinte : deux lignes de même
   empreinte sont la clé privée et la clé publique d'une même paire.
5. **Lire [references/table-de-gravite.md](references/table-de-gravite.md)** avant de commenter : elle
   dit ce que chaque profil affirme, sur quelle source, avec quelle confiance, et comment réviser la
   table quand une source change.
6. **Compléter ce que le script ne sait pas.** Pour les lignes de tête du tableau des priorités,
   demander ou retrouver :
   - la durée pendant laquelle la donnée protégée doit rester confidentielle, ou la signature vérifiable ;
   - le responsable de l'actif ;
   - si une signature est émise ou seulement vérifiée ;
   - la dépendance à un fournisseur (bibliothèque, HSM, éditeur) et sa date de support post-quantique.
7. **Ordonner.** Le script trie par niveau, exposition, criticité et durée de vie. Reprendre cet ordre
   et le corriger avec l'étape 6, selon cette logique :
   1. ce qui est déjà cassé (`critique`) ;
   2. l'échange de clés des flux exposés : le passage à l'hybride est réversible et sans effet sur les
      clients anciens, et il arrête la capture pour déchiffrement ultérieur ;
   3. les signatures et identités sur les familles de l'alerte, en commençant par ce qui signe pour
      longtemps (autorités, signature de code, horodatage) ;
   4. le reste, au fil des renouvellements.
8. **Rédiger `rapport.md`** : remplacer chaque passage « À rédiger », garder les tableaux, et suivre le
   plan ci-dessous. Dans les fiches par système, la « voie proposée » de chaque système qui ne peut
   pas migrer tout de suite dit comment on le traite en attendant : mise à niveau prévue, solution
   d'attente (tailles classiques renforcées), isolement réseau, surveillance du trafic.

## Plan du rapport

Garder ce plan, que `assess.py` prépare :

1. Périmètre et date, inventaires utilisés.
2. Profils appliqués, avec leur confiance et leur réserve.
3. Synthèse : le tableau des niveaux, puis trois phrases.
4. Priorités : le tableau, puis l'ordre de traitement proposé et sa raison.
5. Règles déclenchées, avec la colonne « Normatif ».
6. Conforme ou à faible enjeu ; tests et code tiers.
7. Fiches par système, avec la voie proposée pour chacun.
8. Sources des règles.
9. Limites : ce qui n'a pas été inventorié, les constats « à qualifier », les hypothèses.

## Règles de rédaction

- Reprendre la confiance et la réserve de chaque profil telles que la table les donne. En particulier,
  l'avis de décembre 2026 ne dit d'aucun algorithme qu'il est cassé : écrire « non approuvé CNSA, à
  repérer en priorité », pas « algorithme compromis ».
- Distinguer ce qui est une exigence (`Normatif : oui`), une exigence sous condition, et une
  recommandation. Un écart d'audit ne se déclare que sur une exigence.
- « À qualifier » n'est ni conforme ni dangereux : lister ces actifs et dire ce qui manque.
- Ne pas additionner les constats de sources différentes comme s'ils étaient indépendants : un même
  algorithme vu dans le code, la configuration et la sonde est un seul problème.
- Écrire les chiffres du script, sans les arrondir ni les regrouper autrement.

## Pièges

- Un niveau `conforme` sur un échange hybride ne dit rien de l'authentification du même service :
  regarder la ligne du certificat.
- Avec le profil `alerte-2026-12`, un hybride ou un algorithme fondé sur ML-KEM-768 ou ML-DSA-65
  sort `faible` : il protège du quantique, mais reste sous la cible de l'avis (ML-KEM-1024, ML-DSA-87).
- Un certificat échu garde son niveau cryptographique et figure en plus dans « Certificats échus » :
  encore servi, c'est un incident ; sinon, un reliquat à supprimer.
- Le même dépôt inventorié depuis deux racines ne compte qu'une fois quand les chemins se recouvrent
  (`conf/nginx.conf` et `depot/conf/nginx.conf`, même ligne) ; deux copies dans des dossiers sans
  rapport restent deux emplacements.
- `eidas` seul ne juge pas ce qui est déjà déprécié (RSA 1024 y sort « à qualifier ») : toujours
  l'accompagner de `socle`.
- Un serveur qui accepte l'hybride *et* le classique fait apparaître les groupes classiques en
  `élevé` : c'est voulu, un client ancien les négocie encore. Le dire plutôt que de les masquer.
- Les CBOM d'autres outils n'ont pas toujours la taille de clé : ces actifs sortent moins bien
  classés. Le signaler dans les limites.
