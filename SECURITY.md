# Sécurité

## Signaler un problème

Signaler en privé par le formulaire GitHub du dépôt : onglet **Security**, puis **Report a vulnerability**
([lien direct](https://github.com/DocaposteInno/ilex-pqc/security/advisories/new)). Ne publier ni secret
ni preuve d'exploitation dans une issue ouverte.

## Ce qu'un plugin peut faire

Un plugin exécute du code avec les droits de l'utilisateur. `check` signale tout fichier qu'il ne
reconnaît pas comme inerte ; cette règle et les chemins sensibles sont décrits dans [docs/ci.md](docs/ci.md). `CODEOWNERS` attribue les chemins sensibles et les scripts à un
responsable, avec les limites décrites dans [docs/ci.md](docs/ci.md) ; son avis devient obligatoire une fois
les règles de l'hébergeur activées (section 4).
Les mises à jour automatiques de plugins ne conviennent qu'à une marketplace interne.
Réglages d'organisation : [docs/organisation.md](docs/organisation.md).

## Contrôles automatiques

`uv run tools/marketplace.py ci` enchaîne les contrôles de sécurité décrits dans
[docs/ci.md](docs/ci.md). Ces scans complètent la revue sans la remplacer : une consigne malveillante en
texte visible peut les traverser.

Un ajout externe indique son origine, sa licence et la référence examinée. En cas de version défectueuse,
retirer le plugin (table `renames`, voir [CONTRIBUTING.md](CONTRIBUTING.md)), prévenir les consommateurs et publier une
correction sans déplacer l'ancien tag.
