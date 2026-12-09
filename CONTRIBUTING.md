# Contribuer à la marketplace

Prérequis : Git et [uv](https://docs.astral.sh/uv/getting-started/installation/) ; aucun environnement à créer.

## 1. Ajouter une capacité

```sh
uv run tools/marketplace.py add skill analyse-exemple --description "Analyzes a supplied example when the user asks for an assessment."
```

La procédure complète (skill, agent, hook, test local) est la skill
[ajouter-capacite](.claude/skills/ajouter-capacite/SKILL.md), chargée par Claude Code, Copilot CLI et
OpenCode ; Codex la suit par le renvoi d'`AGENTS.md`. Elle n'existe qu'à cet endroit : une copie dans
`.agents/skills/`, que Copilot CLI et OpenCode lisent aussi, ferait doublon ; selon le client, la skill
serait chargée deux fois ou une copie masquerait l'autre (Copilot CLI n'en garde qu'une). Son
`metadata.internal: true` la masque au CLI `skills` (`npx skills add`), qui sinon la copierait dans le projet
d'un utilisateur avec les skills des plugins ; garder ce champ et la première phrase de la description :
une installation par nom reste possible. Pour évaluer une skill : [docs/evaluer.md](docs/evaluer.md).

## 2. Vérifier

```sh
uv run tools/marketplace.py build
uv run tools/marketplace.py ci
```

`ci` lance les contrôles de la CI sans clé de modèle ; leur liste et le contenu à relire, signalé en
`WARNING` (tout fichier non reconnu comme inerte), sont décrits dans [docs/ci.md](docs/ci.md). Commiter le résultat de `build` avec les sources.

## 3. Versions

La version d'un plugin est le champ `version` de son `plugin.json` (`X.Y.Z`, ou `X.Y.Z-beta.1` pour une
pré-version). Les clients ne récupèrent une mise à jour que si cette version change : l'augmenter dans
toute branche qui modifie le plugin, puis lancer `build`. `ci` refuse un plugin modifié depuis la branche
cible (`origin/main` en local) sans version plus haute. Le champ `keywords` devient `tags` dans l'index.

Le `name` d'un plugin ne change pas : les installations et les réglages y font référence. Pour changer le
libellé affiché, renseigner `displayName` dans `plugin.json`. Pour un renommage inévitable ou un retrait,
ajouter une table `renames` à `.claude-plugin/marketplace.json` (`build` la conserve) :
[documentation Claude Code](https://code.claude.com/docs/en/plugins/host-marketplace.md#rename-or-remove-a-plugin).

## 4. Proposer et relire

Ouvrir une PR qui indique le problème, les contrôles exécutés et leurs limites. Le relecteur vérifie
que la description dit quoi et quand, que les liens sont locaux au plugin, qu'aucun secret n'est présent,
que la licence d'un contenu repris est indiquée et que chaque `WARNING` de contenu à relire est justifié
(docs/ci.md).
Avec un seul mainteneur, indiquer l'absence de revue indépendante.

## 5. Publier

Les clients lisent la branche par défaut : une release n'est pas nécessaire pour installer.
Pour marquer une version, fusionner puis pousser un tag (ne jamais le déplacer) :

```sh
git tag vX.Y.Z && git push origin vX.Y.Z
```

La CI relance les contrôles sur le tag puis crée la release.

## 6. Mettre à jour les fichiers communs

Les fichiers communs (CI, outils, guides) viennent du modèle Copier. Depuis un état Git propre, dans une
branche dédiée, après lecture des notes de la version visée :

```sh
uvx --python 3.12 --from copier==9.19.1 copier update --defaults
```

Copier prend le dernier tag publié du modèle. Si la version visée ajoute une question, son CHANGELOG
indique la migration. Résoudre les conflits à la main (aucun marqueur ni `.rej` ne doit rester), ne pas
éditer `.copier-answers.yml`, relire les fichiers supprimés, puis lancer `build` et `ci`. Changer une réponse
se fait par `-d question=valeur` ; ne pas redonner une valeur déjà reportée à la main dans un fichier (par
exemple `security_contact` dans `SECURITY.md`) : Copier signalerait un conflit. Copier préserve
README, CHANGELOG, `plugins/**` et l'index ; il fusionne le reste. Ne jamais passer `--trust`.
