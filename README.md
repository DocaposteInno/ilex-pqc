<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/banner.png">
  <img src="docs/assets/banner.webp" width="100%" alt="ilex-pqc : une courbe elliptique se défait en points qui s'ordonnent en treillis, où un chemin vert rejoint un point — inventorier, classer, migrer">
</picture>

# ilex-pqc

Skills d'audit et de migration post-quantique : inventaire cryptographique du code, des serveurs et des certificats, rapport de risque, remédiation.

[![CI](https://github.com/DocaposteInno/ilex-pqc/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/DocaposteInno/ilex-pqc/actions/workflows/ci.yml)

Cette marketplace est un dépôt Git qui publie des **plugins** : des lots de skills, d'agents et de hooks
installables en une commande dans Claude Code, Copilot CLI, Codex et OpenCode (via APM). Chaque plugin est
versionné, et les contrôles de la CI valident le dépôt à chaque changement.

## Sommaire

- [Démarrage rapide](#démarrage-rapide)
- [Plugins disponibles](#plugins-disponibles)
- [Installer, mettre à jour, retirer](#installer-mettre-à-jour-retirer)
- [Avec APM](#avec-apm)
- [Accès au dépôt privé](#accès-au-dépôt-privé)
- [Sécurité et confiance](#sécurité-et-confiance)
- [Contribuer](#contribuer)
- [Licence](#licence)

## Démarrage rapide

Choisir un plugin dans le [tableau](#plugins-disponibles), puis remplacer `x` par son nom.

| Client | Ajouter la marketplace (une fois) | Installer |
| --- | --- | --- |
| Claude Code | `/plugin marketplace add DocaposteInno/ilex-pqc` | `/plugin install x@ilex-pqc` |
| Copilot CLI | `copilot plugin marketplace add DocaposteInno/ilex-pqc` | `copilot plugin install x@ilex-pqc` |
| Codex | `codex plugin marketplace add DocaposteInno/ilex-pqc` | `codex plugin add x@ilex-pqc`, puis une nouvelle session |
| OpenCode (APM) | `apm marketplace add DocaposteInno/ilex-pqc` | `apm install x@ilex-pqc --target codex` |

Compatibilité :

| Client | Skills | Agents | Hooks | Serveurs MCP |
| --- | :-: | :-: | :-: | :-: |
| Claude Code | oui | oui | oui | oui |
| Copilot CLI | oui | oui | oui | oui |
| Codex | oui | non | app de bureau seulement | oui |

Un plugin ne fournit que certains de ces éléments. Avec APM et `--target codex`, seules les skills et les agents
sont installés.

## Plugins disponibles

<!-- plugins:start -->
| Plugin | Description | Version |
| --- | --- | --- |
| `pqc` | Migration post-quantique : inventaire cryptographique du code, des serveurs (TLS, SSH, configurations) et des certificats, clés et HSM ; rapport de risque sourcé (alerte NSA de décembre 2026, calendrier quantique, eIDAS) ; remédiation mesurée avant et après. | 0.1.0 |
<!-- plugins:end -->

### pqc

Savoir où l'on utilise de la cryptographie, ce qui presse, et corriger en le prouvant.

#### Ce que ces skills résolvent

| Le problème | Pourquoi il est là | Ce que les skills apportent |
| --- | --- | --- |
| **On ne sait pas où est la cryptographie.** | Elle est dans le code, les configurations, les certificats, les HSM, les équipements réseau. Personne n'en a la liste, et on ne migre pas ce qu'on n'a pas inventorié. | Un inventaire par surface, au même format, avec pour chaque usage l'algorithme, la taille ou la courbe, et l'emplacement exact. |
| **Ce qui est capté aujourd'hui sera lisible demain.** | Un échange de clés classique enregistré maintenant pourra être déchiffré par un ordinateur quantique : la confidentialité à dix ans se joue dès à présent. | La mesure de ce que chaque service négocie vraiment, puis l'activation de l'échange hybride, qui protège sans casser les clients anciens. |
| **Une signature engage pour longtemps.** | Autorités de certification, signature de code, horodatage, documents signés : ce qui est signé doit rester vérifiable après le changement d'algorithme. | L'inventaire des certificats et des clés avec leurs échéances, et un plan plutôt qu'un réglage pour ce qui ne se corrige pas d'un coup. |
| **Les textes changent plus vite que les systèmes.** | Avis de la NSA de décembre 2026, calendrier européen 2030 et 2035, règles eIDAS de 2027 : chaque référentiel a ses seuils, et ils bougent. | Des règles de gravité séparées de l'inventaire, datées, qui citent leur source et disent si elle impose ou recommande. Quand un texte change, on révise la table, pas l'audit. |
| **« C'est corrigé » ne prouve rien.** | Une directive écrite dans un fichier n'est pas un service qui l'applique : bibliothèque trop ancienne, autre bloc de configuration, répartiteur devant le serveur. | Une mesure avant, une mesure après, et un comparateur qui dit ce qui est corrigé, ce qui reste et ce qui est apparu. |
| **Des clients négocient encore de l'ancien, mais lesquels ?** | Un serveur en transition accepte l'hybride et le classique. On ne peut retirer le classique qu'en sachant qui s'en sert. | La lecture d'une capture réseau, session par session, sans rien déchiffrer. |

#### Le parcours

```mermaid
flowchart LR
    A[Code] --> I
    B[Serveurs et trafic] --> I
    C[Certificats, clés, HSM] --> I
    I[Inventaires CBOM] --> R[Rapport priorisé]
    T[(Règles datées et sourcées)] --> R
    S[(Registre des systèmes)] --> R
    R --> M[Remédiation]
    M -. nouvelle mesure .-> I
```

| Étape | Skill | Ce qu'elle rend |
| --- | --- | --- |
| Inventorier le code | `crypto-inventory-code` | Les appels cryptographiques par fichier et ligne (Java, Python, Go, .NET, JavaScript, C/C++, Rust) : asymétrique, symétrique, hachage, JWT, et les configurations du dépôt |
| Auditer un service | `crypto-audit-host` | Les groupes d'échange de clés TLS réellement acceptés, hybrides compris ; la chaîne de certificats ; l'échange de clés et les clés d'hôte SSH ; les réglages de nginx, Apache, HAProxy, sshd, strongSwan et du Wi-Fi ; ce que les sessions négocient dans une capture réseau |
| Inventorier les clés | `crypto-inventory-pki` | Algorithme, taille, validité et rôle de chaque certificat et de chaque clé, ML-DSA et SLH-DSA compris : fichiers, magasins Java, HSM, identités (JWKS, SAML), images de conteneurs |
| Décider | `crypto-risk-report` | Un diagnostic priorisé : chaque actif reçoit un niveau, la règle qui le justifie et sa source ; une fiche par système avec produit, responsable, criticité et voie proposée |
| Corriger | `crypto-remediate` | La correction d'un constat, appliquée de façon additive, avec la mesure avant et après |

#### Démarrer

Dans le projet ou sur le serveur à auditer, demander par exemple :

- « fais l'inventaire cryptographique de ce dépôt » ;
- « ce serveur est-il prêt pour le post-quantique ? », en donnant l'hôte et le port ;
- « inventorie les certificats et les clés de ce dossier » ;
- « regarde dans cette capture réseau quels clients négocient encore du classique » ;
- « classe ces inventaires et dis-moi quoi corriger en premier » ;
- « active l'échange de clés hybride sur ce nginx ».

Les scripts demandent Python 3.9 ou plus, sans autre dépendance. La sonde TLS utilise la commande
`openssl` : il faut la version 3.5 ou plus pour tester les groupes post-quantiques, sinon le résultat
indique « non testé », jamais « non supporté ».

#### Ce que l'on obtient

Le verdict de la sonde sur un serveur en transition :

```json
{
  "groupe_par_défaut": "X25519MLKEM768",
  "groupes_acceptés": ["X25519MLKEM768", "SecP384r1MLKEM1024", "P-384"],
  "aes128_accepté": true,
  "tls1.2": true,
  "verdict": "hybride accepté, mais le serveur accepte encore le classique : seuls les clients qui proposent l'hybride sont protégés",
  "authentification": "classique"
}
```

Puis, dans le rapport, une ligne par système :

| Système | Produit et version | Responsable | Criticité | Pire niveau | Algorithmes à traiter | Voie proposée |
| --- | --- | --- | --- | --- | --- | --- |
| Frontal web | nginx 1.29.8, OpenSSL 3.5.5 | Équipe plateforme | haute | élevé | RSA-2048, ECDH-Curve25519 | Hybride en tête ce trimestre, retrait du classique quand la capture ne montre plus de client ancien |

#### Les règles appliquées

Quatre profils, à choisir selon le périmètre. Chaque rapport rappelle leur confiance et leurs réserves.

| Profil | Contenu | Confiance |
| --- | --- | --- |
| `socle` | Ce qui est déprécié indépendamment du quantique : RSA court, SHA-1, DSA, 3DES | élevée |
| `alerte-2026-12` | L'avis NSA de décembre 2026 : ce qui est hors des suites CNSA 2.0 et 1.0, AES et SHA compris | élevée sur le contenu ; l'avis ne dit d'aucun algorithme qu'il est cassé |
| `quantique` | Tout l'asymétrique classique, avec les jalons 2030 et 2035 | élevée sur le principe |
| `eidas` | ETSI TS 119 312 V2.1.1, pour les services de confiance | élevée |

Les algorithmes recommandés sont les plus solides là où les deux extrémités les connaissent
(ML-KEM-1024 en hybride avec P-384, ML-DSA-87, SLH-DSA pour les racines), et les plus répandus ailleurs
(`X25519MLKEM768`, le seul que proposent les navigateurs).

#### Limites

- Une sonde ouvre des connexions, une capture écoute un réseau : ne les utiliser que sur ce que l'on
  administre, avec l'accord de l'exploitant. Rien n'est déchiffré.
- L'inventaire de code repose sur des règles par langage : il ne voit ni les binaires, ni la
  cryptographie faite par une bibliothèque tierce, ni un algorithme choisi à l'exécution.
- IPsec, QUIC, les KMS de cloud et les archives signées ne sont pas sondés : les skills disent comment
  les relever à la main.
- Le Wi-Fi n'a pas de mode post-quantique normalisé : l'inventaire le relève, la protection vient de la
  couche au-dessus.
- La table de gravité est datée du 3 décembre 2026 ; elle dit pour chaque source comment elle a été lue.

Détail de la table et de sa révision :
[table-de-gravite.md](plugins/pqc/skills/crypto-risk-report/references/table-de-gravite.md).

## Installer, mettre à jour, retirer

Les clients ne récupèrent une mise à jour que si la version du plugin change.

| Action | Claude Code | Copilot CLI | Codex |
| --- | --- | --- | --- |
| Voir les plugins | `/plugin` | `copilot plugin marketplace browse ilex-pqc` | `codex plugin list -m ilex-pqc` |
| Mettre à jour | `/plugin marketplace update ilex-pqc` | `copilot plugin marketplace update ilex-pqc` puis `copilot plugin update x` | `codex plugin marketplace upgrade ilex-pqc` (met aussi à jour les plugins installés) |
| Retirer | `/plugin uninstall x@ilex-pqc` | `copilot plugin uninstall x` | `codex plugin remove x@ilex-pqc` |

## Avec APM

[APM](https://microsoft.github.io/apm/) (Agent Package Manager) installe les plugins dans le projet, avec un
fichier de verrouillage (`apm.lock.yaml`) qui fige les versions et un audit d'intégrité. Il convient
aux équipes qui veulent des installations reproductibles, ou à OpenCode, qui n'a pas de commande native.

```sh
apm marketplace add DocaposteInno/ilex-pqc
apm marketplace browse ilex-pqc        # lister les plugins
apm install x@ilex-pqc --target codex  # ou --target claude
apm outdated                                         # versions plus récentes disponibles
apm update                                           # mettre à jour et réécrire le verrou
apm uninstall x@ilex-pqc
```

Ajouter `apm.yml` et `apm.lock.yaml` au dépôt du projet : `apm install --frozen` reproduit alors exactement
l'installation, et `apm audit --ci` la contrôle en CI. Une politique d'organisation (liste des sources
autorisées, versions épinglées) se passe à `apm audit --ci --policy` : exemple dans
[docs/organisation.md](docs/organisation.md#apm-facultatif).

Une seule voie par projet, plugin natif ou APM. Depuis APM 0.38, `--target claude` dépose le plugin entier
dans `.agents/plugins/` et l'active dans `.claude/settings.json` et `.github/copilot/settings.json` ;
`--target codex` copie les skills dans `.agents/skills/` et les agents dans `.codex/agents/`. Avec les deux
voies, le même plugin existe deux fois : selon le client, il est chargé deux fois ou une copie masque l'autre,
qui ne reçoit plus ses mises à jour.

## Accès au dépôt privé

Ce dépôt est public : l'installation ne demande aucune authentification. Pour un clone privé ou une
copie interne, les clients lancent Git sans pouvoir demander d'identifiant : lancer une fois `gh auth login`
puis `gh auth setup-git`. Sans clé SSH GitHub, définir aussi `CLAUDE_CODE_PLUGIN_PREFER_HTTPS=1` pour
Claude Code.

## Sécurité et confiance

Un plugin exécute du code avec vos droits (hooks, scripts, serveurs MCP) : n'installer que depuis une
marketplace de confiance, et relire ce qu'un plugin contient avant de l'activer.

- Chaque changement passe par une revue des responsables du dépôt et par les contrôles de la CI :
  [docs/ci.md](docs/ci.md).
- Les fichiers qui peuvent exécuter du code (hooks, scripts, `.mcp.json`) sont signalés à la relecture.
- Signaler une vulnérabilité : [SECURITY.md](SECURITY.md).

## Contribuer

Ajouter une skill, un agent ou un plugin, vérifier et publier : [CONTRIBUTING.md](CONTRIBUTING.md). Réglages
d'organisation des clients : [docs/organisation.md](docs/organisation.md). Évaluer une skill par modèle :
[docs/evaluer.md](docs/evaluer.md).

```text
plugins/<plugin>/
├── .claude-plugin/plugin.json   # name, description, version
├── skills/<skill>/SKILL.md      # une skill par dossier, avec references/ et scripts/ si besoin
├── agents/<agent>.md            # facultatif
└── hooks/hooks.json             # facultatif, à relire (docs/ci.md)
```

## Licence

MIT ([LICENSE](LICENSE)).
