# Évaluer une skill (facultatif)

Ce dépôt ne fournit aucun outil d'évaluation. Chaque client a son propre format de cas ; pour réutiliser
des cas entre outils, écrire une fois les requêtes au format de
[agentskills.io](https://agentskills.io/skill-creation/evaluating-skills.md) : `evals/evals.json` pour les
scénarios et une liste `{query, should_trigger}` pour le déclenchement.

| Client | Comment évaluer |
| --- | --- |
| Claude Code | [`claude plugin eval`](https://code.claude.com/docs/en/plugins/cli-reference.md#plugin-eval) (format propre à Claude Code) ; skill [skill-creator](https://github.com/anthropics/skills/tree/main/skills/skill-creator) pour itérer sur la description |
| Copilot CLI | `copilot -p "..." -s --no-ask-user --output-format=json`, résultat lu avec `jq` ([référence de la CLI](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference)) ; suite complète : [microsoft/waza](https://github.com/microsoft/waza) |
| OpenCode | `opencode run --format json` (appel de l'outil `skill`) ; suite : [promptfoo](https://www.promptfoo.dev/docs/providers/opencode-sdk/) avec `opencode:sdk` |
| Codex | méthode d'OpenAI [eval-skills](https://developers.openai.com/blog/eval-skills) avec `codex exec --json` |
| Plusieurs clients | [SkillGym](https://github.com/callstackincubator/skillgym) |

La validation du format (`skills-ref validate`) est décrite dans [ci.md](ci.md).
