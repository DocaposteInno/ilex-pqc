# Outils externes d'inventaire de code

À lire à l'étape 3, quand le dépôt contient du Java, du Python ou du JavaScript et que Docker ou
l'outil est disponible. Leurs CBOM se passent tels quels à `crypto-risk-report`, avec celui du scanner.

État relevé le 2026-12-03 par une recherche documentaire ; **aucune de ces commandes n'a été exécutée
pour écrire cette skill**. Vérifier la version et l'aide de l'outil avant de s'y fier.

| Outil | Langages | Forme | Sortie |
| --- | --- | --- | --- |
| [cbomkit-action](https://github.com/cbomkit/cbomkit-action) 2.3.0 | Java, Python (Go annoncé par le moteur) | image Docker `ghcr.io/cbomkit/cbomkit-action` | `cbom.json` CycloneDX |
| [cdxgen](https://github.com/cdxgen/cdxgen) 13.9.0, commande `cbom` | JavaScript, TypeScript, magasins de clés et certificats Java | binaire autonome | CycloneDX 1.7 |
| [sonar-cryptography](https://github.com/cbomkit/sonar-cryptography) 1.7.0 | Java, Python, Go | greffon : exige un serveur SonarQube | `cbom.json` |

## cbomkit-action hors de GitHub

L'image attend les variables d'une action GitHub. Forme à essayer, en épinglant une version (le fichier
`action.yml` du projet pointe sur `:edge`) :

```sh
docker run --rm -v "$PWD":/work -e GITHUB_WORKSPACE=/work -e GITHUB_OUTPUT=/work/.cbomkit-output \
  ghcr.io/cbomkit/cbomkit-action:<version>
```

Pièges signalés : le code Java doit être compilé avant le scan (variable `CBOMKIT_JAVA_REQUIRE_BUILD`),
et les dépôts ont quitté l'organisation PQCA pour `cbomkit/*`.

## Ce que ces outils ne font pas

Aucun ne couvre C, C++ ni Rust, et aucun ne lit les directives de configuration (`ssl_ecdh_curve`,
`KexAlgorithms`). C'est le rôle du scanner de cette skill.

## Outils à ne pas reprendre

- cryptobom-forge : dernière version en janvier 2024, dépend de CodeQL.
- Les skills publiques de migration post-quantique examinées donnent des résultats faux : l'une compte
  toute poignée de main TLS 1.3 comme hybride, l'autre déduit l'échange de clés du nom de la suite.
