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
import sys

RANK = {"ok": 0, "low": 1, "medium": 2, "unknown": 3, "high": 4, "critical": 5}
LABEL = {"critical": "critique", "high": "élevé", "medium": "moyen", "low": "faible",
         "ok": "conforme", "unknown": "à qualifier"}


def index(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        report = json.load(fh)
    out = {}
    for asset in report["assets"]:
        name = asset["family"] + (f"-{asset['param']}" if asset.get("param") else "")
        for occ in asset["occurrences"]:
            where = occ["location"] if asset.get("source") in ("tls", "ssh", "hsm", "pki") else \
                occ["location"].rsplit(":", 1)[0]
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
    args = parser.parse_args(argv)
    before, after = index(args.before), index(args.after)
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
        elif key not in before and a["level"] == "ok":
            result["protection ajoutée"].append(line(key, a["level"]))
    result["bilan"] = {k: len(v) for k, v in result.items()}
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 1 if result["aggravé"] or result["apparu"] else 0


if __name__ == "__main__":
    sys.exit(main())
