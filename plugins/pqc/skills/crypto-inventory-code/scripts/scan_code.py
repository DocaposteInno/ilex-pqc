#!/usr/bin/env python3
"""Inventorie la cryptographie d'un dépôt de code et écrit un CBOM CycloneDX 1.7.

Usage : python scripts/scan_code.py <dossier> --out inventaire-code.cbom.json
Sortie standard : un résumé JSON (fichiers lus, constats par famille et par langage, indices).
Bibliothèque standard uniquement. Ne lit jamais plus que le texte des fichiers suivis.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqclib  # noqa: E402
import rules_code  # noqa: E402
import rules_config  # noqa: E402

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox",
             "target", "dist", "build", "out", ".gradle", ".idea", ".next", "coverage",
             ".terraform", "bower_components", ".mypy_cache", ".ruff_cache"}
VENDOR = re.compile(r"(^|/)(vendor|third[_-]?party|external|deps|node_modules)/", re.I)
TEST = re.compile(r"(^|/)(tests?|__tests__|spec|testdata|fixtures?|mocks?|examples?)/"
                  r"|(^|/)test_[^/]+$|[._-](test|spec)\.[a-z]+$|_test\.go$|Tests?\.(java|cs|kt)$", re.I)
TEXT_EXT = {".json", ".xml", ".md", ".txt", ".pem", ".pub", ".jwk", ".jwks", ".html", ".gradle",
            ".sql", ".rb", ".php", ".swift", ".dart", ".ex", ".erl", ".lua", ".pl", ".ps1",
            ".key", ".crt", ".cer", ".csr", ".p8", ".pk8"}
# Clés, certificats et magasins : leur présence est signalée même quand le fichier est binaire.
KEY_MATERIAL_EXT = {".key", ".pem", ".crt", ".cer", ".der", ".p8", ".pk8", ".p12", ".pfx", ".jks",
                    ".jceks", ".keystore", ".truststore", ".bks", ".csr"}
MAX_BYTES = 2_000_000


def context_of(rel: str, include_vendored: bool):
    if VENDOR.search(rel):
        return "vendor" if include_vendored else None
    return "test" if TEST.search(rel) else "prod"


def rules_for(name: str, ext: str):
    """Retourne [(règles compilées, source)] applicables à ce fichier."""
    sets = []
    lower = name.lower()
    code = rules_code.BY_NAME.get(lower) or rules_code.BY_EXTENSION.get(ext)
    if code is not None:
        sets.append((COMPILED[id(code)], "code:" + rules_code.LANGUAGE[id(code)]))
    if ext in rules_config.EXTENSIONS or lower in rules_config.NAMES or (not ext and code is None):
        sets.append((COMPILED["config"], "config"))
    if sets or ext in TEXT_EXT or not ext:
        sets.append((COMPILED["generic"], "code:generic"))
    return sets


COMPILED: dict = {}


def compile_all():
    for rules in list(rules_code.BY_EXTENSION.values()) + list(rules_code.BY_NAME.values()):
        COMPILED.setdefault(id(rules), pqclib.compile_rules(rules))
    COMPILED["config"] = pqclib.compile_rules(rules_config.RULES)
    COMPILED["generic"] = pqclib.compile_rules(rules_code.GENERIC)


def scan(root: str, include_vendored: bool = False):
    compile_all()
    findings, hints = [], []
    stats = collections.Counter()
    material = []
    single = os.path.isfile(root)
    given = os.path.normpath(root).replace(os.sep, "/").lstrip("/")
    if single:
        walk = [(os.path.dirname(root) or ".", [], [os.path.basename(root)])]
        root = os.path.dirname(root) or "."
    else:
        walk = os.walk(root)
    for base, dirs, files in walk:
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS or (include_vendored and d == "node_modules"))
        for name in sorted(files):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            ext = os.path.splitext(name)[1].lower()
            if ext in KEY_MATERIAL_EXT and (single or context_of(rel, include_vendored) is not None):
                material.append(rel)
            sets = rules_for(name, ext)
            if not sets:
                continue
            # Un fichier seul garde le contexte que disent ses dossiers (`tests/`, `vendor/`).
            context = context_of(given if single else rel, include_vendored or single)
            if context is None:
                stats["fichiers_tiers_ignorés"] += 1
                continue
            try:
                if os.path.islink(path) or os.path.getsize(path) > MAX_BYTES:
                    stats["fichiers_trop_gros_ou_liens"] += 1
                    continue
                with open(path, "rb") as fh:
                    raw = fh.read()
            except OSError:
                stats["fichiers_illisibles"] += 1
                continue
            if b"\x00" in raw[:4096]:
                continue
            text = raw.decode("utf-8", "replace")
            stats["fichiers_lus"] += 1
            for rules, source in sets:
                found, hinted = pqclib.scan_text(text, rules, source=source, location=rel, context=context,
                                                 skip_comments=source == "config")
                findings.extend(found)
                hints.extend(hinted)
    return findings, hints, stats, material


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", help="dossier du dépôt à analyser (ou un fichier seul)")
    parser.add_argument("--out", default="inventaire-code.cbom.json", help="fichier CBOM à écrire ('-' : sortie standard)")
    parser.add_argument("--include-vendored", action="store_true",
                        help="analyser aussi le code tiers embarqué (vendor/, node_modules/...)")
    parser.add_argument("--asymmetric-only", action="store_true",
                        help="ne pas relever le chiffrement symétrique ni les fonctions de hachage")
    args = parser.parse_args(argv)
    if not os.path.exists(args.root):
        parser.error(f"dossier introuvable : {args.root}")
    findings, hints, stats, material = scan(args.root, args.include_vendored)
    if args.asymmetric_only:
        findings = [f for f in findings if f["family"] not in ("SYM", "HASH")]
    pqclib.write_json(pqclib.to_cbom(findings, tool="crypto-inventory-code", target=os.path.basename(os.path.abspath(args.root))), args.out)
    summary = {
        "cbom": args.out, **stats,
        "constats": len(findings),
        "par_famille": dict(collections.Counter(pqclib.asset_name(f) for f in findings).most_common()),
        "par_source": dict(collections.Counter(f["source"] for f in findings)),
        "par_contexte": dict(collections.Counter(f["context"] for f in findings)),
        "langages_sans_règle": "Swift, Kotlin natif, PHP, Ruby, Dart : seules les règles génériques s'appliquent",
        "indices": hints[:50],
    }
    if material:
        summary["fichiers_de_clés_et_certificats"] = {
            "nombre": len(material), "exemples": material[:20],
            "à_faire": "Les lire avec crypto-inventory-pki (type, taille, échéance). Une clé privée versionnée "
                       "est un incident distinct de la migration : la signaler."}
    if args.out != "-":
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
