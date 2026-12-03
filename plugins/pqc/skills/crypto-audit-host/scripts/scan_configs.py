#!/usr/bin/env python3
"""Lit les réglages cryptographiques des fichiers de configuration d'un serveur.

Usage : python scripts/scan_configs.py <dossier|fichier> [...] --out inventaire-config.cbom.json
Exemple : python scripts/scan_configs.py /etc/nginx /etc/ssh /etc/haproxy /etc/swanctl

Reconnaît nginx, Apache, HAProxy, Envoy, OpenSSH, strongSwan, la JVM et openssl.cnf. Une
directive absente n'apparaît pas : le logiciel applique alors ses valeurs par défaut, que
seule une sonde (probe_tls.py, probe_ssh.py) révèle.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqclib  # noqa: E402
import rules_config  # noqa: E402

MAX_BYTES = 2_000_000


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="+")
    parser.add_argument("--out", default="inventaire-config.cbom.json")
    args = parser.parse_args(argv)
    rules = pqclib.compile_rules(rules_config.RULES)
    findings, hints, files = [], [], 0
    for root in args.paths:
        if os.path.isfile(root):
            candidates = [root]
        else:
            candidates = [os.path.join(b, n) for b, _, names in os.walk(root) for n in sorted(names)]
        for path in candidates:
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    continue
                with open(path, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            if b"\x00" in raw[:4096]:
                continue
            files += 1
            found, hinted = pqclib.scan_text(raw.decode("utf-8", "replace"), rules, source="config", location=path,
                                             skip_comments=True)
            findings.extend(found)
            hints.extend(hinted)
    pqclib.write_json(pqclib.to_cbom(findings, tool="crypto-audit-host/scan_configs", target=",".join(args.paths)), args.out)
    print(json.dumps({
        "cbom": args.out, "fichiers_lus": files, "constats": len(findings),
        "par_directive": dict(collections.Counter(f["rule"] for f in findings)),
        "par_famille": dict(collections.Counter(pqclib.asset_name(f) for f in findings).most_common()),
        "indices": hints[:50],
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
