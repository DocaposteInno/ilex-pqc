# Réglages d'organisation (facultatif)

## Claude Code

Ces réglages sont des **réglages gérés** : l'utilisateur ne peut pas les modifier. Ils se posent dans les
réglages gérés côté serveur (console d'administration de claude.ai), par une politique MDM ou dans un fichier
`managed-settings.json` du poste : emplacements dans la
[documentation des réglages gérés](https://code.claude.com/docs/en/managed-settings.md#where-each-mechanism-stores-the-policy),
référence complète dans [Manage plugins for your organization](https://code.claude.com/docs/en/plugins/org.md).

```json
{
  "strictKnownMarketplaces": [{"source": "github", "repo": "DocaposteInno/ilex-pqc"}],
  "extraKnownMarketplaces": {
    "ilex-pqc": {"source": {"source": "github", "repo": "DocaposteInno/ilex-pqc"}, "autoUpdate": true}
  },
  "enabledPlugins": {"mon-plugin@ilex-pqc": true},
  "disableSideloadFlags": true,
  "pluginTrustMessage": "Plugins approuvés par l'équipe ilex-pqc."
}
```

- `strictKnownMarketplaces` : seules ces sources de marketplace sont installables. L'entrée doit être
  identique à la commande d'installation du README (`DocaposteInno/ilex-pqc`) : une autre forme de la même adresse
  (avec ou sans `.git`, `git@…`) ne correspond pas. Pour accepter toutes les formes de l'hôte, utiliser
  `{"source": "hostPattern", "hostPattern": "^github\\.com$"}` (expression ancrée). Cette liste ne
  filtre pas les entrées externes d'une marketplace autorisée : elles sont relues ici avant fusion
  ([docs/ci.md](ci.md)). Sans entrée `{"source": "skills-dir"}`, les plugins rangés dans un dossier de skills
  (`.claude/skills/<x>/.claude-plugin/plugin.json`) ne se chargent plus ; les skills simples ne sont pas
  concernées.
- `extraKnownMarketplaces` déclare la marketplace sur chaque poste ; `autoUpdate` (désactivé par défaut)
  la met à jour en arrière-plan, ce qui ne convient qu'à une marketplace interne relue.
- `enabledPlugins` installe et active des plugins ; `false` bloque un plugin.
- `disableSideloadFlags` refuse `--plugin-dir`, `--plugin-url` et les autres chargements hors marketplace :
  les contributeurs de la marketplace testent alors leurs plugins sur un poste sans ce réglage.
- `allowManagedHooksOnly: true` (option) n'exécute que les hooks que l'organisation déploie : ceux des
  plugins activés par l'utilisateur ne tournent plus. Il bloque aussi les plugins à source `command`, sauf
  si `disableCommandPluginSources` vaut `false`.
- `pluginTrustMessage` complète l'avertissement affiché avant l'installation d'un plugin.
- `syncClaudeAiPlugins: false` arrête le chargement des plugins activés sur le compte claude.ai, que la
  liste d'autorisation ne couvre pas.

## Copilot CLI

Les réglages gérés d'entreprise de GitHub Copilot (fichier `managed-settings.json`, MDM ou serveur)
acceptent pour Copilot CLI les mêmes clés `strictKnownMarketplaces` (qui désactive aussi les marketplaces
intégrées), `extraKnownMarketplaces` (avec `autoUpdate`) et `enabledPlugins`, avec la même valeur que
ci-dessus. Une entrée gérée ne peut pas être changée localement. Voir
[Managing plugin marketplaces and plugins with enterprise-managed settings](https://docs.github.com/en/copilot/how-tos/administer-copilot/manage-for-enterprise/use-managed-settings/manage-plugin-marketplaces-and-plugins)
et la [liste des clés prises en charge](https://docs.github.com/en/copilot/reference/enterprise-administrators/enterprise-managed-settings#supported-keys).

## Codex

Le fichier `requirements.toml` de l'organisation (par exemple `/etc/codex/requirements.toml`) limite les
marketplaces installables. Ces clés ne sont pas documentées officiellement : elles ont été vérifiées dans le
code de Codex 0.165 et sont à revérifier à chaque mise à jour de Codex.

```toml
[marketplaces]
restrict_to_allowed_sources = true

[marketplaces.allowed_sources.ilex-pqc]
source = "git"
url = "https://github.com/DocaposteInno/ilex-pqc.git"
```

`ref` (facultatif) fixe une branche ou un tag. Codex ignore les entrées externes de source `github` : `check`
les signale.

## APM (facultatif)

[APM](https://microsoft.github.io/apm/) installe les plugins avec un lock (`apm.lock.yaml`) et un audit :
`apm marketplace add DocaposteInno/ilex-pqc` puis `apm install x@ilex-pqc --target claude` (ou `codex`).
APM installe dans le projet (`.agents/plugins/` déclaré dans `.claude/settings.json` pour `claude`,
`.agents/skills/` et `.codex/agents/` pour `codex`) : choisir une seule voie par projet, plugin natif ou APM.
Sinon le même plugin existe deux fois : selon le client, il est chargé deux fois ou une copie masque l'autre,
qui ne reçoit plus ses mises à jour.
Politique d'exemple pour le projet consommateur, à passer à `apm audit --ci --policy` :

```yaml
name: "ilex-pqc consumer policy"
version: "1.0.0"
enforcement: block
fetch_failure: block
dependencies:
  allow:
    - "DocaposteInno/ilex-pqc"
    - "DocaposteInno/ilex-pqc/**"
  require_pinned_constraint: true
mcp:
  allow: []
  trust_transitive: false
```

