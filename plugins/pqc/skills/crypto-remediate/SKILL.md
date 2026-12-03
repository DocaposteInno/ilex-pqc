---
name: crypto-remediate
description: Fixes one cryptographic finding at a time on the way to post-quantum cryptography - enabling hybrid ML-KEM key exchange in nginx, Apache, HAProxy, OpenSSH, strongSwan or application TLS settings, raising key sizes and curves, replacing RSA/ECDSA/Ed25519 API calls, planning certificate and signing-key changes - with a measurement before and after. Use whenever the user asks to make a server, service or codebase post-quantum or quantum-safe, to enable X25519MLKEM768 or mlkem768x25519, to migrate away from RSA, P-256 or Ed25519, to apply the fixes from a crypto audit or PQC readiness report, or to harden TLS/SSH key exchange against harvest-now-decrypt-later.
---
# crypto-remediate

Corrige un constat cryptographique à la fois, avec une mesure avant et une mesure après. Une
migration cryptographique casse des clients quand elle va trop vite : chaque changement se fait de
façon additive d'abord, se prouve, puis seulement se durcit.

Les chemins `scripts/` et `references/` sont relatifs à ce dossier.

## Étapes

1. **Partir d'un constat précis** : un actif, un emplacement, une règle. Il vient en général de
   `rapport.json` (skill `crypto-risk-report`). Sans rapport, lancer d'abord la skill d'inventaire
   de la cible : la mesure « avant » est ce qui prouvera la correction.
2. **Ranger le constat dans une catégorie**, qui décide de la marche à suivre :

   | Catégorie | Exemples | Risque du changement | Référence |
   | --- | --- | --- | --- |
   | A. Échange de clés d'un service | TLS, SSH, IKEv2 sans groupe hybride | faible : l'hybride s'ajoute en tête, le classique reste en repli | [references/serveurs.md](references/serveurs.md) |
   | B. Échange de clés dans le code | liste de groupes TLS figée, `KeyAgreement` ECDH | faible à moyen | [references/code.md](references/code.md) |
   | C. Taille ou courbe d'une clé de signature | RSA 2048, P-256, Ed25519 pour un certificat, un JWT, une clé SSH | moyen : tous les vérificateurs doivent accepter la nouvelle clé | [references/signatures.md](references/signatures.md) |
   | D. Signature post-quantique | passer à ML-DSA ou SLH-DSA | élevé : formats, tailles, outils de validation | [references/signatures.md](references/signatures.md) |
   | E. Données déjà signées ou chiffrées | archives, sauvegardes, documents signés | élevé : ne se corrige pas par un réglage | [references/signatures.md](references/signatures.md) |
   | F. Chiffrement symétrique ou hachage | AES-128, SHA-1, 3DES dans une configuration ou un appel | faible à moyen : vérifier que les deux extrémités connaissent la cible | [references/code.md](references/code.md) |

3. **Lire la référence de la catégorie**, puis **vérifier que la cible sait faire** ce qu'on va lui
   demander : version du logiciel et de sa bibliothèque TLS (`nginx -V`, `ssh -V`, `openssl version`,
   version du JDK ou du runtime). Les versions minimales des références sont des repères datés : la
   documentation de la version installée fait foi.
4. **Proposer le changement à l'utilisateur avant de l'appliquer** : le diff exact, ce qui peut
   casser, comment revenir en arrière. Sur un système en service, c'est lui qui décide du moment et
   qui recharge le service.
5. **Appliquer de façon additive.** Ajouter l'algorithme post-quantique ou plus fort *avant* les
   existants ; ne retirer un algorithme classique que dans un second temps, quand les journaux
   montrent que plus aucun client ne le négocie.
6. **Valider la syntaxe, puis recharger** : `nginx -t`, `sshd -t`, `haproxy -c -f`, `apachectl -t`,
   compilation et tests pour du code. Garder une session ouverte pendant un changement SSH.
   Une sonde lancée avant le rechargement mesure encore l'ancien réglage. Si le logiciel n'est pas
   sur la machine où l'on travaille, la syntaxe n'est pas validée : le dire, livrer le diff, et
   laisser la validation et la mesure « après » à qui exploite le service.
7. **Mesurer après**, avec la même commande qu'avant, et comparer :

   ```sh
   python3 scripts/compare.py rapport-avant/rapport.json rapport-apres/rapport.json
   ```

   `compare.py` lit des `rapport.json`, pas la sortie brute d'une sonde : passer chaque mesure par
   `assess.py` de `crypto-risk-report` (`--out-dir rapport-avant`, puis `rapport-apres`). Il liste
   ce qui est corrigé, ce qui reste, ce qui est apparu et les protections ajoutées. Un repli
   classique ajouté avec l'hybride sort en « apparu » et donne le code de retour 1 : c'est attendu
   pendant la transition, le champ `lecture` de la sortie l'explique.
   La comparaison se fait par emplacement : mêmes hôtes et mêmes fichiers avant et après. Si les
   fichiers ont changé de dossier entre les deux mesures (`/etc/nginx` avant, une copie de travail
   après), le script rapproche les deux racines et le dit dans `racines_rapprochées` ;
   `--keep-paths` compare les chemins tels quels.
   Si rien ne correspond, tout sort « corrigé » d'un côté et « apparu » de l'autre, et le champ
   `lecture` le signale.
   Une correction n'est faite que si la mesure le montre.
8. **Rendre** : le constat traité, le diff, les deux mesures, ce qui reste classique et pourquoi, et
   la prochaine étape (retrait du classique, renouvellement de certificat).

## Ce qu'il ne faut pas faire

- **Retirer la vérification d'un algorithme ancien** tant que des signatures ou des jetons existants
  en dépendent : on perd la capacité de vérifier le passé. On arrête d'*émettre*, on continue de
  *vérifier*.
- **Écrire sa propre implémentation** de ML-KEM ou ML-DSA, ou embarquer une bibliothèque
  expérimentale (liboqs) en production : utiliser l'implémentation de la plateforme.
- **Passer en post-quantique pur** là où un texte demande l'hybride : pour un acteur français,
  hybride par défaut, sauf signatures fondées sur le hachage (SLH-DSA, LMS, XMSS).
- **Prendre le groupe le plus répandu pour le plus solide** : `X25519MLKEM768` est le plus
  compatible, `SecP384r1MLKEM1024` le plus solide. Le choix dépend de qui se connecte ; la référence
  de la catégorie le détaille.
- **Annoncer « post-quantique »** un service dont seul l'échange de clés est hybride : son
  authentification reste classique. Le dire tel quel.
- **Changer une clé d'autorité, de signature de code ou d'horodatage** dans la foulée d'un audit :
  cela se planifie (cérémonie, diffusion de la nouvelle ancre, recouvrement). Rendre un plan.

## Pièges

- Un groupe hybride écrit dans la configuration d'un serveur dont la bibliothèque TLS est trop
  ancienne provoque, selon le logiciel, une erreur au démarrage ou un repli silencieux sur le
  classique : d'où la mesure après.
- La poignée de main hybride est plus grosse (environ 1,2 ko de plus dans le premier message) : des
  équipements intermédiaires anciens la rejettent. Si des clients échouent après le changement,
  regarder les pare-feu et répartiteurs avant de revenir en arrière.
- Un répartiteur ou un CDN devant le serveur termine souvent TLS : c'est lui qu'il faut configurer,
  puis le tronçon jusqu'à l'origine.
