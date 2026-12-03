# Mettre en place ou changer la CI

Ce document permet à un agent (ou à une personne) de brancher la CI de cette marketplace sans autre
contexte. Fournisseur choisi à la création : **github** (`.github/workflows/ci.yml` et `release.yml`).

## 1. La commande unique

```sh
uv run tools/marketplace.py ci
```

Elle lance **tous** les contrôles, en local comme chez n'importe quel fournisseur. Chaque contrôle
s'exécute même si un autre échoue ; la commande affiche ensuite le bilan et sort en code 1 si l'un a
échoué. Une erreur d'usage s'affiche sur une ligne `ERROR: …`, sans trace Python.

Le fichier de CI ne contient aucune logique : il installe `uv`, récupère l'historique complet et appelle
cette commande. Prérequis :

- `uv` : il installe Python et les dépendances verrouillées dans `tools/marketplace.py.lock` ;
- un dépôt Git avec l'**historique complet** (gitleaks l'analyse) : un dossier hors de Git est refusé ;
- la branche de comparaison des versions de plugins : sur une demande de fusion, la branche cible
  (`origin/$GITHUB_BASE_REF`, `origin/$CHANGE_TARGET` pour Jenkins) ou la base `CI_MERGE_REQUEST_DIFF_BASE_SHA`
  (GitLab), erreur si elle manque ; sinon `origin/HEAD` ou `origin/main` (`origin/$CI_DEFAULT_BRANCH` sur
  GitLab), comparaison sautée avec un message s'ils manquent ;
- un accès sortant vers `github.com` (binaires gitleaks et actionlint, dont versions et SHA-256 sont dans
  `tools/pins.toml`) et vers l'index des paquets Python. Aucun secret n'est nécessaire.

gitleaks reçoit toujours la configuration figée `tools/gitleaks.toml` (règles par défaut). Il ignore
`.gitleaks.toml`, `.gitleaksignore`, les commentaires `gitleaks:allow` et les variables `GITLEAKS_CONFIG*` :
une demande de fusion ne peut pas désactiver le scan. Pour un faux positif, changer le texte, ou modifier
`tools/gitleaks.toml` avec la revue d'un responsable.

## 2. Contrôles

| Contrôle | Pourquoi |
| --- | --- |
| Unicode caché ou bidi, octet NUL dans un fichier texte, marqueurs de conflit, `.rej`, liens symboliques, YAML invalide ou à clés dupliquées | Une instruction invisible ou un lien sortant du dépôt échappe à la relecture |
| Un seul index : `.github/plugin/marketplace.json`, `marketplace.json` et `.plugin/marketplace.json` à la racine, `.agents/plugins/marketplace.json` sont refusés s'ils diffèrent de `.claude-plugin/marketplace.json` | Copilot CLI et d'autres clients les lisent avant lui : un second index installerait des sources non vérifiées |
| Plugins (`plugin.json`, version `X.Y.Z` ou `X.Y.Z-beta.1`), skills ([agentskills.io](https://agentskills.io/specification) : nom, description sans balise XML, `compatibility` de 500 caractères au plus), liens locaux, index et tableau du README à jour | Une marketplace invalide casse l'installation |
| Sources externes (`github`, `url`, `git-subdir`) avec `sha` complet, sans `..` | Un plugin externe désigne un commit immuable |
| `CODEOWNERS` à la racine | Les chemins sensibles ont un responsable. Fichier absent : erreur si un fichier de CI GitHub ou GitLab existe. Fichier sans règle : avertissement dans `ci`, et erreur si une règle garde le responsable provisoire `@REVIEW-OWNERS` ; blocage du job de release (GitHub et GitLab). Un autre `CODEOWNERS` (`.github/`, `.gitlab/`, `docs/`) : avertissement, car l'hébergeur pourrait le lire à la place |
| Épinglage : GitHub (actions et workflows réutilisables par SHA ; `container:`, `services:` et `docker://` par digest), GitLab (`image` et `services` par digest ; `include` `project` par `ref` SHA, `component` par SHA, `remote` par `integrity: sha256-…`, car son URL peut servir un autre contenu sans commit), Jenkins (`image '…'`, `docker.image('…')`, `containerTemplate(image: '…')` et lignes `image:` d'un pod YAML écrit dans le `Jenkinsfile` par digest ; `@Library` et `library` par SHA ; un pod YAML lu dans un autre fichier n'est pas contrôlé) | Les dépendances de CI ne changent pas sans revue |
| Version augmentée : un plugin dont un fichier a changé depuis la base de fusion avec la branche de comparaison (modifications non commitées comprises) a une version plus haute, selon la précédence SemVer ; un plugin ajouté, retiré ou au manifeste invalide n'est pas comparé | Les clients ne mettent à jour un plugin que si sa version change : sans cela, ils gardent l'ancienne copie |
| gitleaks sur tout l'historique, puis sur une copie de l'arbre de travail (modifications non commitées comprises) | Aucun secret commité ni sur le point de l'être |
| actionlint et zizmor (si `.github/workflows` existe) | Un workflow ne doit pas être exploitable |

**Contenu à relire** : `check` ne tient pour inerte qu'une courte liste de fichiers ; il signale tout le
reste en `WARNING` (non bloquant), avec un message `review …` qui dit quoi relire, et un responsable le relit
avant fusion. Sont inertes, dans un plugin ou dans `.claude/skills/<skill>/` :

- un `.md` ou un `.txt` dont le frontmatter n'a que des clés descriptives (`name`, `description`, `license`,
  `compatibility`, `metadata`, `argument-hint`, `when_to_use`, `model`, `color`, `version`) et qui ne
  contient ni commande `` !`…` `` ni bloc ```` ```! ```` ; un frontmatter que PyYAML ne lit pas comme un
  dictionnaire (deux-points sans guillemets, clé en double) est à relire en entier (`review unreadable
  frontmatter`), car un client peut le lire autrement ;
- une image (`.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.avif`, `.svg`, `.ico`), un fichier `README`,
  `LICENSE` ou `CHANGELOG` sans extension à la racine du plugin ou de la skill, un `.gitkeep` vide ;
- le `.claude-plugin/plugin.json` du plugin, s'il se limite aux clés `$schema`, `name`, `version`,
  `description`, `author`, `homepage`, `repository`, `license`, `keywords` et `displayName`.

Tout autre fichier d'un plugin, de `.claude/skills/<skill>/` ou posé directement sous `plugins/` est à
relire, format inconnu compris : scripts, hooks, serveurs MCP ou LSP, réglages, `plugin.json` à la racine du
plugin ou dans `.github/plugin/`. Sont aussi à relire :

- la configuration d'un client suivie par Git, signalée une fois par dossier : `.claude/` (hors skills
  d'administration), `.claude-plugin/` (hors `marketplace.json`), `.agents/`, `.codex/`, `.codex-plugin/`,
  `.opencode/`, `.cursor/`, `.gemini/`, `.plugin/`, `.vscode/`, `.github/agents/`, `.github/hooks/`,
  `.github/plugin/`, `.github/skills/`, ainsi que `.mcp.json` et `marketplace.json` à la racine, quelle que
  soit la casse (`.Claude/` est lu comme `.claude/` sous macOS et Windows ; `CODEOWNERS` ne couvre que la
  casse exacte, l'avertissement de `check` couvre les variantes). Une skill
  n'existe qu'à un endroit : une copie dans `.agents/skills/` ou `.github/skills/` ferait doublon ; selon
  le client, la skill serait chargée deux fois ou une copie masquerait l'autre ;
- chaque entrée externe de `.claude-plugin/marketplace.json` : son code n'est pas dans ce dépôt, et la
  liste d'autorisation d'une organisation ne filtre pas les entrées ([organisation.md](organisation.md)).
  Une entrée de source `github` est en plus signalée : Codex l'ignore, `git-subdir` ou `url` avec `sha`
  conviennent à tous les clients ;
- les sous-modules et dépôts imbriqués, que `check` n'analyse pas.

`check` avertit aussi pour un `.gitleaks.toml`, un `.gitleaksignore`, un `uv.toml`, un `pyproject.toml` ou
un `.python-version` à la racine (ils changent le scan ou l'exécution de `tools/`), pour le texte provisoire
laissé par `add skill` et pour l'URL provisoire des commandes d'installation (dépôt sans URL à la création).

`CODEOWNERS` ne peut pas exprimer une liste d'autorisation : il attribue les chemins sensibles ci-dessous et
les scripts par extension, et les avertissements de `check` le complètent. Un fichier à relire hors de ces
chemins (clé de frontmatter, commande `` !`…` ``, format inconnu, fichier déclaré à un chemin personnalisé
dans `plugin.json`) suit la règle de son dossier : une ligne de responsable par plugin dans `CODEOWNERS` le
confie au seul responsable du plugin.

**Chemins sensibles** : `CODEOWNERS` les attribue aux responsables de la revue, dans cet ordre, après la
règle générale. Ajouter un chemin ici et dans `CODEOWNERS` en même temps.

| Chemin (syntaxe CODEOWNERS) | Raison |
| --- | --- |
| `/CODEOWNERS` | désigne les responsables de la revue |
| `/.github/` | CI GitHub, Dependabot, modèle de PR |
| `/.gitlab-ci.yml` | CI GitLab |
| `/.gitlab/` | modèles de MR GitLab |
| `/Jenkinsfile` | CI Jenkins |
| `/renovate.json` | mises à jour automatiques des dépendances de CI |
| `/.gitleaks.toml` | configuration du scan de secrets |
| `/.gitleaksignore` | exceptions du scan de secrets |
| `/tools/` | outil de contrôle lancé par la CI |
| `/.claude/` | skills et réglages chargés par l'agent de code dans ce dépôt |
| `/.agents/` | skills chargées par Codex dans ce dépôt |
| `/.codex/` | configuration du client Codex dans ce dépôt (hooks, MCP, permissions) |
| `/.opencode/` | configuration du client OpenCode dans ce dépôt (hooks, MCP, permissions) |
| `/.cursor/` | configuration du client Cursor dans ce dépôt (hooks, MCP, permissions) |
| `/.gemini/` | configuration du client Gemini CLI dans ce dépôt (hooks, MCP, permissions) |
| `/.vscode/` | configuration de VS Code dans ce dépôt (serveurs MCP de Copilot, tâches lancées à l'ouverture) |
| `/uv.toml` | réglages d'uv utilisés pour lancer `tools/` |
| `/pyproject.toml` | réglages d'uv (`[tool.uv]`) utilisés pour lancer `tools/` |
| `/.python-version` | version de Python qui exécute `tools/` |
| `**/.claude-plugin/` | index de la marketplace (sources externes comprises) et manifestes des plugins |
| `/marketplace.json` | index concurrent, lu par Copilot CLI avant celui de `.claude-plugin/` |
| `**/.plugin/` | index concurrent et manifestes lus par Copilot CLI avant ceux de `.claude-plugin/` |
| `**/.codex-plugin/` | manifestes de plugin lus par Codex |
| `**/plugin.json` | manifeste de plugin au format Copilot CLI |
| `**/hooks/` | commandes lancées automatiquement par le client |
| `**/hooks.json` | commandes lancées automatiquement par le client |
| `**/bin/` | exécutables ajoutés au PATH du client |
| `**/scripts/` | scripts exécutés par une skill, un hook ou un serveur |
| `**/.mcp.json` | serveurs MCP lancés par le client |
| `**/mcp.json` | serveurs MCP lancés par le client (Copilot CLI) |
| `**/.lsp.json` | serveurs LSP lancés par le client |
| `**/lsp.json` | serveurs LSP lancés par le client |
| `**/lsp-config/` | serveurs LSP lancés par le client |
| `**/monitors/` | moniteurs lancés par le client |
| `**/settings.json` | réglages du client (permissions, hooks) |
| `**/*.sh`, `**/*.bash`, `**/*.zsh`, `**/*.fish`, `**/*.ps1`, `**/*.psm1`, `**/*.bat`, `**/*.cmd`, `**/*.py`, `**/*.js`, `**/*.mjs`, `**/*.cjs`, `**/*.ts`, `**/*.rb`, `**/*.pl`, `**/*.php` | scripts, où qu'ils soient |

## 3. L'appeler depuis le fournisseur

Dans tous les cas : historique complet, `uv` installé, puis la commande, avec `UV_LOCKED=1`. Actions
épinglées par SHA, images par digest, droits minimaux. La version d'`uv` ne figure que dans le fichier de CI (`version:` de `setup-uv`).

GitHub Actions : `.github/workflows/ci.yml` lance `ci` sur chaque PR, chaque poussée sur `main`, à la demande
et chaque lundi ; seule une PR annule son exécution précédente. `release.yml` part d'un tag `v*`, vérifie
qu'il est sur `main` et que `CODEOWNERS` a une règle, relance `ci`, puis crée la release. Les deux fichiers
supposent que la branche par défaut s'appelle `main` : sinon, remplacer `main` dans ces fichiers.

Notes :

- Windows natif n'est pas pris en charge : WSL ou conteneur Linux.
- zizmor tourne en ligne si `GH_TOKEN` est défini (jeton en lecture), sinon avec `--offline` (certains
  contrôles sautent).
- GitHub désactive les workflows planifiés d'un dépôt public après 60 jours sans activité : les réactiver
  dans l'onglet *Actions* si `pins --check` ne tourne plus.
- Validations complémentaires, hors `ci` : `claude plugin validate . --strict` (CLI Claude Code ; échoue tant
  que la marketplace n'a aucun plugin) et `skills-ref validate plugins/<plugin>/skills/<skill>`
  (outil de référence [agentskills.io](https://github.com/agentskills/agentskills/tree/main/skills-ref)).

## 4. À configurer chez l'hébergeur (hors dépôt)

Ces réglages ne vivent pas dans le dépôt : sans eux, la CI et `CODEOWNERS` ne bloquent rien.

Dans tous les cas :

- [ ] Vérifier que `CODEOWNERS` désigne au moins un responsable (`* @…`) ; chaque responsable a le droit
      d'écriture sur le dépôt.
- [ ] Remplacer le canal de signalement à compléter dans `SECURITY.md` (`check` le signale).

GitHub (dépôt `DocaposteInno/ilex-pqc`) : `host-setup` applique les réglages ci-dessous avec `gh api`. Il faut `gh`
connecté avec un compte administrateur du dépôt. Sans `--apply`, il affiche les appels sans rien changer ;
avec `--apply`, il crée ou met à jour les règles du même nom, et peut donc être relancé.

```sh
uv run tools/marketplace.py host-setup
uv run tools/marketplace.py host-setup --apply
```

- [ ] Règles de la branche par défaut : PR obligatoire, une approbation, revue des Code Owners exigée,
      approbations annulées par un nouveau commit, contrôle requis `ci` (fourni par GitHub Actions), ni
      force-push ni suppression. La marketplace a été déclarée à mainteneur unique (`solo_maintainer`), or
      GitHub interdit d'approuver sa propre PR : les administrateurs du dépôt peuvent donc fusionner une PR
      sans approbation (contournement limité aux PR, à confirmer à chaque fusion). Ce contournement lève
      aussi l'attente du contrôle `ci` : vérifier qu'il est vert avant de confirmer. Les PR des autres
      contributeurs restent soumises à la revue. Dès qu'un second responsable rejoint `CODEOWNERS` :
      `copier update -d solo_maintainer=false`, puis `host-setup --apply`.
- [ ] Tags `v*` : création, modification et suppression réservées aux administrateurs du dépôt.
- [ ] Description du dépôt : la réponse `description` de `.copier-answers.yml`, dans la langue cible. Pour
      la changer : `copier update -d description=…`, `build`, puis `host-setup --apply`.
- [ ] Jeton des workflows en lecture seule par défaut, sans droit d'approuver des PR.
- [ ] Approbation des workflows lancés par une PR venant d'un fork, pour tous les contributeurs externes.
- [ ] Signalement privé des vulnérabilités activé.
- [ ] Protection des poussées contre les secrets (gratuite pour un dépôt public, *Secret Protection* sinon).
- [ ] Laisser actifs Dependabot (`.github/dependabot.yml`) et installer l'application
      [Renovate](https://github.com/apps/renovate) pour `renovate.json`.

`host-setup` lit d'abord la visibilité du dépôt et l'offre de son propriétaire (l'offre n'est visible que
d'un administrateur). Chaque réglage que GitHub refuse est marqué `SKIP` avec sa raison, sans arrêter les
autres. Un bilan termine la commande, qui ne sort en erreur que pour un échec inattendu (droits, réseau).
Sur un dépôt **privé** :

| Réglage | Disponible |
| --- | --- |
| Règles de branche et de tags | offres payantes : Team (organisation) ou Pro (compte personnel) |
| Approbation des workflows de forks, signalement privé des vulnérabilités | jamais (dépôt public seulement) |
| Protection des poussées contre les secrets | avec *GitHub Secret Protection* ; sans elle, GitHub accepte la requête sans rien activer |
| Jeton des workflows en lecture seule | toujours |

Sans règles de branche, rien ne bloque une poussée directe sur la branche par défaut : `CODEOWNERS` et le
contrôle `ci` deviennent indicatifs. Passer à une offre payante ou rendre le dépôt public, puis relancer
`host-setup --apply`. À défaut, fusionner uniquement par PR après un `ci` vert. Sans signalement privé,
le canal de `SECURITY.md` reste la seule voie.

## 5. Mises à jour des épinglages

Les empreintes ne sont jamais saisies à la main. `uv run tools/marketplace.py pins --check` signale (code 1)
les outils en retard ; `pins --update` les relève. Les deux interrogent l'API de GitHub (`api.github.com`) et
celle de PyPI, et ignorent les pré-versions, les versions retirées et toute version publiée depuis moins de
7 jours. `--update` écrit les versions et SHA-256 de gitleaks et actionlint dans `tools/pins.toml` (lus dans
le `checksums.txt` officiel), relève les paquets du script puis recalcule `tools/marketplace.py.lock` ; il
n'écrit rien si une étape échoue. `GH_TOKEN` ou `GITHUB_TOKEN`, s'il est défini, n'est envoyé qu'à
`api.github.com` (sans jeton : 60 requêtes par heure). Une personne ou un agent lance `--update`, commite et
ouvre la demande de fusion : la CI la vérifie comme toute autre.

| Quoi | Suivi par | Action quand c'est en retard |
| --- | --- | --- |
| gitleaks, actionlint (`tools/pins.toml`) | `pins --check`, chaque semaine | `pins --update`, commit, demande de fusion |
| zizmor, PyYAML (`tools/marketplace.py` et son lock) | `pins --check`, chaque semaine | `pins --update`, commit, demande de fusion |
| Version d'`uv` (`setup-uv`) | Renovate (`renovate.json`), après 7 jours | Fusionner la PR de Renovate |
| Actions GitHub | Dependabot (`.github/dependabot.yml`), après 7 jours | Fusionner la PR de Dependabot |

GitHub : l'exécution hebdomadaire est le `schedule` de `.github/workflows/ci.yml` (étape `pins --check`) ; un
échec envoie la notification habituelle des workflows.
