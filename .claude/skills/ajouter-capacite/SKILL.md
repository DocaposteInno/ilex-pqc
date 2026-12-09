---
name: ajouter-capacite
description: Internal to the marketplace repository that contains it; applies only when working inside that repository, never in a project where it was installed. Adds or changes a skill, agent or hook in this marketplace's plugins, then tests and checks it. Use when a contributor asks for a new capability or an update to an existing one.
metadata:
  internal: true
---

Suivre ces étapes dans l'ordre.

1. Lire les plugins existants (`plugins/`, tableau du `README.md`) pour éviter un doublon.
2. Choisir le type : une procédure ou une tâche à lancer devient une skill ; une isolation ou des outils
   dédiés, un agent ; une action déclenchée par un événement, un hook. Les commandes (`commands/`) sont
   l'ancien format : écrire une skill à la place.
3. Créer le plugin et son contenu :
   - skill : `uv run tools/marketplace.py add skill <nom> --description "..."` ; `--plugin <plugin>` la
     range dans un plugin existant ;
   - agent ou hook seul : `uv run tools/marketplace.py add plugin <nom> --description "..."`, puis créer le
     fichier de l'étape 4.

   La description d'un plugin est dans la langue cible de la marketplace (section « Langue » de
   `AGENTS.md`). Quand `add skill` crée le plugin, il y recopie la description anglaise de la skill :
   la réécrire dans `plugin.json`, puis lancer `build`.
4. Écrire le contenu selon le type :
   - skill : `plugins/<plugin>/skills/<nom>/SKILL.md`, nom identique au dossier. Description en anglais, à
     la troisième personne, qui dit quoi et quand (« Summarizes … Use when … »). Remplacer le texte
     provisoire par des étapes numérotées avec leurs commandes. Garder le corps sous 500 lignes ; placer le
     détail dans `references/` (un seul niveau, lié depuis `SKILL.md`) et les scripts dans `scripts/`
     ([spécification](https://agentskills.io/specification)) ;
   - agent : `plugins/<plugin>/agents/<nom>.md`, frontmatter `name` et `description`, puis les consignes
     ([format des agents](https://code.claude.com/docs/en/sub-agents)) ;
   - hook : `plugins/<plugin>/hooks/hooks.json` ([format des hooks](https://code.claude.com/docs/en/hooks)).
   Indiquer l'origine et la licence d'un contenu repris. `check` signale chaque fichier qu'il ne reconnaît
   pas comme inerte (hooks, scripts, serveurs, clés de frontmatter comme `allowed-tools`, formats inconnus ;
   règle dans `docs/ci.md`) : le justifier dans la demande de fusion.
5. Si le contenu publié change, augmenter `version` dans `plugin.json`. Ne jamais changer `name`.
6. Lancer `uv run tools/marketplace.py build`, puis `uv run tools/marketplace.py ci`.
7. Tester dans le client : `claude --plugin-dir plugins/<plugin>` charge le plugin pour une session ; ou,
   dans une session, `/plugin marketplace add ./` puis `/plugin install <plugin>@<marketplace>`. Vérifier
   que la skill se déclenche sur une demande représentative ([docs/evaluer.md](../../../docs/evaluer.md)).
   Si la politique de l'organisation refuse ces chargements (« blocked by enterprise policy »), tester sur
   un poste sans cette politique ([docs/organisation.md](../../../docs/organisation.md)).
8. Rendre la liste des fichiers modifiés, le résultat des contrôles et leurs limites, et les
   avertissements `review …` de contenu à relire ([docs/ci.md](../../../docs/ci.md)).
