#!/usr/bin/env python3
"""Compare deux rapports de crypto-risk-report (avant et après une correction).

Usage : python scripts/compare.py avant/rapport.json apres/rapport.json
Affiche en JSON ce qui est corrigé, ce qui reste, ce qui est apparu, et les protections ajoutées
(actifs conformes nouveaux, par exemple un groupe hybride). Code de retour 1 si un actif à traiter
est apparu ou s'est aggravé : un repli classique ajouté en même temps que l'hybride en fait partie.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

RANK = {"ok": 0, "low": 1, "medium": 2, "unknown": 3, "high": 4, "critical": 5}
POST_QUANTUM = ("HYBRID-KEM", "ML-KEM", "ML-DSA", "SLH-DSA")
LABEL = {"critical": "critique", "high": "élevé", "medium": "moyen", "low": "faible",
         "ok": "conforme", "unknown": "à qualifier"}


FILE_SOURCES = ("config", "code", "pki")


def load(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            report = json.load(fh)
    except OSError as exc:
        raise SystemExit(f"rapport illisible : {path} ({exc.strerror or exc})")
    except ValueError as exc:
        raise SystemExit(f"{path} n'est pas un fichier JSON valide ({exc})")
    if not isinstance(report, dict) or "assets" not in report:
        raise SystemExit(f"{path} n'est pas un rapport.json de crypto-risk-report (champ « assets » absent) ; "
                         "passer la mesure par assess.py")
    return report


def common_root(report: dict) -> str:
    """Dossier commun aux fichiers d'un rapport, pour comparer des chemins relatifs."""
    paths = [o["location"].replace(os.sep, "/") for a in report["assets"]
             if str(a.get("source", "")).split(":")[0] in FILE_SOURCES for o in a["occurrences"] if "/" in o["location"]]
    if not paths:
        return ""
    root = os.path.commonpath([os.path.dirname(p) or "." for p in paths]) if len(paths) > 1 else os.path.dirname(paths[0])
    return "" if root in (".", "") else root.rstrip("/") + "/"


def index(report: dict, keep_paths: bool) -> dict:
    out = {}
    root = "" if keep_paths else common_root(report)
    for asset in report["assets"]:
        name = asset["family"] + (f"-{asset['param']}" if asset.get("param") else "")
        is_file = str(asset.get("source", "")).split(":")[0] in FILE_SOURCES
        for occ in asset["occurrences"]:
            # L'emplacement entier : le numéro de ligne vit dans un champ séparé, et `hôte:port`
            # doit rester distinct d'un serveur à l'autre. Les chemins de fichiers sont rendus
            # relatifs à leur dossier commun : `/etc/nginx` avant et une copie ailleurs après
            # désignent alors les mêmes fichiers.
            where = occ["location"].replace(os.sep, "/")
            if is_file and root and where.startswith(root):
                where = where[len(root):]
            key = (name, asset["usage"], where)
            if RANK[asset["level"]] >= RANK.get(out.get(key, {}).get("level", "ok"), 0):
                out[key] = {"level": asset["level"], "rules": [h["rule"] for h in asset["hits"]]}
    return out


def line(key, level):
    return {"actif": key[0], "usage": key[1], "où": key[2], "niveau": LABEL[level]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--keep-paths", action="store_true",
                        help="comparer les chemins de fichiers tels quels, sans les rendre relatifs à leur dossier commun")
    args = parser.parse_args(argv)
    before, after = index(load(args.before), args.keep_paths), index(load(args.after), args.keep_paths)
    result = {"corrigé": [], "amélioré": [], "inchangé": [], "aggravé": [], "apparu": []}
    for key, b in before.items():
        a = after.get(key)
        if RANK[b["level"]] <= 1:
            continue
        if a is None or RANK[a["level"]] <= 1:
            result["corrigé"].append(line(key, b["level"]))
        elif RANK[a["level"]] < RANK[b["level"]]:
            result["amélioré"].append(dict(line(key, a["level"]), avant=LABEL[b["level"]]))
        elif RANK[a["level"]] > RANK[b["level"]]:
            result["aggravé"].append(dict(line(key, a["level"]), avant=LABEL[b["level"]]))
        else:
            result["inchangé"].append(line(key, a["level"]))
    result["protection ajoutée"] = []
    for key, a in after.items():
        if key not in before and RANK[a["level"]] > 1:
            result["apparu"].append(line(key, a["level"]))
        elif key not in before and (a["level"] == "ok" or key[0].startswith(POST_QUANTUM)):
            result["protection ajoutée"].append(line(key, a["level"]))
    result["bilan"] = {k: len(v) for k, v in result.items()}
    code = 1 if result["aggravé"] or result["apparu"] else 0
    result["code_de_retour"] = code
    result["lecture"] = (
        "Code 1 : au moins un actif à traiter est apparu ou s'est aggravé. Un repli classique ajouté avec "
        "l'hybride en fait partie : le vérifier, puis l'accepter s'il est voulu."
        if code else "Code 0 : rien n'est apparu ni ne s'est aggravé.")
    if result["apparu"] and result["corrigé"] and not (set(before) & set(after)):
        result["lecture"] += (" Aucun emplacement commun entre les deux rapports : les mesures n'ont sans doute "
                              "pas porté sur les mêmes chemins ou hôtes, ce qui fausse la comparaison.")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
