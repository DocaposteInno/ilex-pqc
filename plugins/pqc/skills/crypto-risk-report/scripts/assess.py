#!/usr/bin/env python3
"""Fusionne des inventaires CBOM et classe chaque actif cryptographique selon une table de gravité.

Usage : python scripts/assess.py inventaire-*.cbom.json --out-dir rapport [--profiles socle,alerte-2026-12,quantique]

Écrit rapport.json (données), rapport.md (tableaux à commenter) et inventaire.cbom.json
(CBOM fusionné, annoté du niveau). Les règles vivent dans data/severity.json : les réviser
là, pas dans ce script. Accepte aussi les CBOM d'autres outils (cdxgen, CBOMkit).
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pqclib  # noqa: E402

LABEL = {"critical": "critique", "high": "élevé", "medium": "moyen", "low": "faible",
         "ok": "conforme", "unknown": "à qualifier"}
ORDER = ["critical", "high", "unknown", "medium", "low", "ok"]
LONG_LIVED_EKU = {"codeSigning", "timeStamping"}
USAGE_FROM_PRIMITIVE = {"signature": "signature", "kem": "key-exchange", "key-agree": "key-exchange",
                        "pke": "encryption", "block-cipher": "symmetric", "ae": "symmetric",
                        "stream-cipher": "symmetric", "hash": "hash", "mac": "hash"}


def _prop(value):
    if value in ("True", "False"):
        return value == "True"
    if value[:1] in "[{" or value in ("true", "false"):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def read_json(path: str, what: str):
    """Lit un fichier JSON ; une erreur donne un message, pas une trace Python."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except OSError as exc:
        raise SystemExit(f"{what} illisible : {path} ({exc.strerror or exc})")
    except ValueError as exc:
        raise SystemExit(f"{what} : {path} n'est pas un fichier JSON valide ({exc})")
    if not isinstance(data, dict):
        raise SystemExit(f"{what} : {path} ne contient pas un objet JSON")
    return data


def load_assets(path: str, skipped: collections.Counter):
    bom = read_json(path, "inventaire")
    assets = []
    for comp in bom.get("components", []):
        if comp.get("type") != "cryptographic-asset":
            continue
        props = {p["name"][len(pqclib.PROP):]: _prop(p.get("value", ""))
                 for p in comp.get("properties", []) if p.get("name", "").startswith(pqclib.PROP)}
        if props.get("derived"):
            continue  # composant de liaison (clé d'un certificat, algorithme de signature), pas un constat
        props.pop("level", None)  # un inventaire déjà classé est reclassé avec la table courante
        occurrences = comp.get("evidence", {}).get("occurrences", [])
        if "family" in props:
            asset = props
            asset["bits"] = int(asset["bits"]) if str(asset.get("bits", "")).isdigit() else None
        else:
            asset = foreign_asset(comp)
            if asset is None:
                skipped[comp.get("name", "?")] += 1
                continue
        asset.setdefault("param", None)
        asset.setdefault("usage", "unknown")
        asset.setdefault("kind", "algorithm")
        asset.setdefault("context", "prod")
        asset["occurrences"] = [dict(o, inventory=os.path.basename(path)) for o in occurrences] or \
            [{"location": os.path.basename(path), "inventory": os.path.basename(path)}]
        assets.append(asset)
        if asset.get("hash_asset"):
            assets.append(dict(asset.pop("hash_asset"), source="externe", kind="algorithm", context="prod",
                               occurrences=[dict(o) for o in asset["occurrences"]]))
    return assets


def foreign_asset(comp: dict):
    """Composant d'un autre outil : on classe d'après son nom et ses propriétés standard."""
    crypto = comp.get("cryptoProperties", {})
    algo = crypto.get("algorithmProperties", {})
    names = [comp.get("name", ""), algo.get("parameterSetIdentifier", ""),
             algo.get("curve", ""), algo.get("ellipticCurve", "")]
    base = pqclib.classify(names[0])
    if base is None:
        return None
    asset = dict(base, source="externe", kind="algorithm")
    digest = pqclib.weak_hash(names[0]) if base["family"] not in ("SYM", "HASH") else None
    if digest:
        asset["hash_asset"] = digest  # « SHA1withRSA » : le hachage cassé de la signature compte aussi
    for extra in names[2:]:
        other = pqclib.classify(extra) if extra else None
        if other and other.get("param"):
            asset["param"], asset["bits"] = other["param"], other["bits"]
    if str(names[1]).isdigit() and asset["family"] in ("RSA", "DSA", "DH") and not asset.get("bits"):
        asset["bits"], asset["param"] = int(names[1]), str(names[1])
    asset["usage"] = asset.get("usage") or USAGE_FROM_PRIMITIVE.get(algo.get("primitive"), "unknown")
    if crypto.get("assetType") == "certificate":
        cert = crypto.get("certificateProperties", {})
        asset.update(kind="certificate", usage="certificate", subject=cert.get("subjectName"),
                     not_after=(cert.get("notValidAfter") or "")[:10] or None)
    return asset


def merge(assets: list):
    merged: dict = {}
    for a in assets:
        ident = a.get("sha256") or a.get("subject")
        if a["kind"] in pqclib.KEY_KINDS:  # deux clés distinctes de même taille restent deux actifs
            ident = a.get("key_id") or a["occurrences"][0]["location"]
        key = (a["family"], a.get("param"), a["usage"], a["kind"], a.get("source"), a["context"],
               ident, a.get("key_type"), a.get("exposure"))
        if a["kind"] in pqclib.KEY_KINDS and a.get("key_id"):
            key = ("key", a["key_id"], a.get("key_type"), a["kind"], a["context"])
        if key in merged:
            merged[key]["occurrences"].extend(a["occurrences"])
        else:
            merged[key] = a
    for a in merged.values():
        a["occurrences"] = distinct_places(a["occurrences"])
    return list(merged.values())


def distinct_places(occurrences: list) -> list:
    """Retire les doublons d'un même fichier vu depuis deux racines (`conf/x:7` et `depot/conf/x:7`).

    Seulement entre deux inventaires différents : dans un même inventaire, `nginx.conf` et
    `deploy/nginx.conf` sont deux fichiers.
    """
    def norm(o):
        text = o["location"].replace(os.sep, "/")
        return text[2:] if text.startswith("./") else text

    kept = []
    for o in sorted(occurrences, key=lambda o: -len(o["location"])):
        tail = "/" + norm(o)
        same = [k for k in kept if k.get("line") == o.get("line") and
                (norm(k) == norm(o) or (o.get("line") and k.get("inventory") != o.get("inventory")
                                        and norm(k).endswith(tail)))]
        if not same:
            kept.append(o)
    order = {id(o): i for i, o in enumerate(occurrences)}
    return sorted(kept, key=lambda o: order[id(o)])


CRITICALITY = {"haute": 8, "moyenne": 3, "basse": 0}


def load_registry(path):
    """Registre des systèmes : qui possède quoi, sur quel produit, avec quelle criticité."""
    if not path:
        return []
    systems = read_json(path, "registre").get("systems", [])
    for system in systems:
        missing = [k for k in ("name", "match") if not system.get(k)]
        if missing:
            raise SystemExit(f"registre : le système {system.get('name', '?')!r} n'a pas de champ {', '.join(missing)}")
        system["criticality"] = system.get("criticality") or "à relever"
        if system["criticality"] not in CRITICALITY and system["criticality"] != "à relever":
            raise SystemExit(f"registre : criticité inconnue pour {system['name']!r} ; valeurs : {', '.join(CRITICALITY)}")
    return systems


def attach_systems(assets: list, systems: list):
    """Rattache chaque emplacement à un système.

    Un `match` doit apparaître dans l'emplacement ou le nom de l'inventaire sans couper un mot :
    `10.0.0.1:22` ne capte ni `10.0.0.1:2222` ni `110.0.0.1:22`. La garde ne s'applique qu'aux
    bords qui sont eux-mêmes une lettre ou un chiffre : `services/portail/` reste un préfixe.
    """
    def whole(m):
        return (r"(?<!\w)" if m[:1].isalnum() else "") + re.escape(m) + (r"(?!\w)" if m[-1:].isalnum() else "")

    for sy in systems:
        sy["_re"] = [re.compile(whole(m)) for m in sy["match"]]
    for a in assets:
        names = []
        for o in a["occurrences"]:
            text = f"{o.get('inventory', '')} {o['location']}"
            hit = next((sy for sy in systems if any(r.search(text) for r in sy["_re"])), None)
            o["system"] = hit["name"] if hit else None
            if hit and hit["name"] not in names:
                names.append(hit["name"])
        a["systems"] = names
        owned = [sy for sy in systems if sy["name"] in names]
        if owned and not a.get("exposure"):
            a["exposure"] = "external" if any(sy.get("exposure") == "external" for sy in owned) else a.get("exposure")
        a["criticality_bonus"] = max((CRITICALITY.get(sy["criticality"], 3) for sy in owned), default=0)
        a["long_data"] = any((sy.get("data_lifetime_years") or 0) >= 10 for sy in owned)
    for sy in systems:
        del sy["_re"]


def is_long_lived(a: dict) -> bool:
    return bool(a.get("ca")) or bool(LONG_LIVED_EKU & set(a.get("eku") or []))


def matches(a: dict, m: dict, classical: set) -> bool:
    bits = a.get("bits")
    checks = {
        "family": lambda v: a["family"] in v,
        "family_classical": lambda v: (a["family"] in classical) == v,
        "param": lambda v: str(a.get("param")) in v,
        "param_not": lambda v: str(a.get("param")) not in v,
        "param_re": lambda v: bool(re.search(v, str(a.get("param") or ""), re.I)),
        "usage": lambda v: a["usage"] in v,
        "kind": lambda v: a["kind"] in v,
        "bits_lt": lambda v: bits is not None and bits < v,
        "bits_le": lambda v: bits is not None and bits <= v,
        "bits_ge": lambda v: bits is not None and bits >= v,
        "bits_unknown": lambda v: (bits is None) == v,
        "sig_hash": lambda v: a.get("sig_hash") in v,
        "self_signed": lambda v: bool(a.get("self_signed")) == v,
        "long_lived": lambda v: is_long_lived(a) == v,
        "eku": lambda v: bool(set(v) & set(a.get("eku") or [])),
        "not_after_gt": lambda v: bool(a.get("not_after")) and a["not_after"] > v,
    }
    for key, value in m.items():
        if key not in checks:
            raise SystemExit(f"data/severity.json : critère inconnu « {key} »")
        if not checks[key](value):
            return False
    return True


def assess(assets: list, table: dict, profiles: list):
    rank = {name: i for i, name in enumerate(table["levels"])}
    classical = set(table["classical"])
    for a in assets:
        hits = []
        if a["family"] == "UNKNOWN":
            a.update(level="unknown", hits=[{
                "profile": "-", "rule": "inconnu", "level": "unknown", "normative": "non",
                "why": f"Algorithme non reconnu ({a.get('param')}) : ni sûr ni dangereux tant qu'il n'est pas identifié.",
                "action": "Identifier l'algorithme, puis compléter data/severity.json ou pqclib.classify."}])
        else:
            for name in profiles:
                for rule in table["profiles"][name]["rules"]:
                    if matches(a, rule["match"], classical):
                        hits.append({"profile": name, "rule": rule["id"], "level": rule["level"],
                                     "normative": rule["normative"], "why": rule["why"], "action": rule["action"]})
                        break
            if hits:
                a["level"] = max((h["level"] for h in hits), key=rank.get)
            else:
                a["level"] = "unknown"
                hits = [{"profile": "-", "rule": "aucune-règle", "level": "unknown", "normative": "non",
                         "why": "Aucune règle des profils choisis ne couvre cet actif.", "action": "Qualifier à la main."}]
            a["hits"] = sorted(hits, key=lambda h: -rank.get(h["level"], 0))
        forgeable = a["usage"] in ("signature", "certificate") or a["kind"] in ("certificate", "key", "hsm-key")
        a["priority"] = (
            {"critical": 100, "high": 70, "unknown": 50, "medium": 40, "low": 10, "ok": 0}[a["level"]]
            + (10 if a.get("exposure") == "external" else 0)
            + (8 if is_long_lived(a) else 0)
            + (4 if forgeable and any(h["profile"] == "alerte-2026-12" and h["level"] == "high" for h in a["hits"]) else 0)
            + a.get("criticality_bonus", 0)
            + (6 if a.get("long_data") and a["usage"] in ("key-exchange", "encryption") else 0)
            - (30 if a["context"] != "prod" else 0))
    assets.sort(key=lambda a: (-a["priority"], pqclib.asset_name(a)))
    return assets


def where(a: dict, limit: int = 3) -> str:
    seen, out = set(), []
    for o in a["occurrences"]:
        text = o["location"] + (f":{o['line']}" if o.get("line") else "")
        if text not in seen:
            seen.add(text)
            out.append(f"`{text}`")
    more = f" (+{len(out) - limit})" if len(out) > limit else ""
    return ", ".join(out[:limit]) + more


def describe(a: dict) -> str:
    name = pqclib.asset_name(a)
    if a["kind"] == "certificate":
        role = "AC" if a.get("ca") else "certificat"
        when = f"ÉCHU depuis le {a['not_after']}" if a.get("expired") else f"expire le {a.get('not_after') or '?'}"
        return f"{name}, {role} « {a.get('subject') or '?'} », {when}"
    if a["kind"] in pqclib.KEY_KINDS:
        label = {"private": "clé privée", "public": "clé publique"}.get(a.get("key_type"), "clé")
        where_ = " (HSM)" if a["kind"] == "hsm-key" else ""
        ident = f", empreinte {a['key_id'][:12]}" if a.get("key_id") else ""
        return f"{name}, {label}{where_}{ident}"
    return name


def grouped(assets: list):
    """Regroupe pour la lecture les actifs identiques vus par plusieurs sources."""
    groups: dict = {}
    for a in assets:
        key = (describe(a), a["usage"], a["level"], tuple(h["rule"] for h in a["hits"]))
        g = groups.setdefault(key, {"asset": a, "occurrences": [], "sources": []})
        g["occurrences"].extend(a["occurrences"])
        if a.get("source") and a["source"] not in g["sources"]:
            g["sources"].append(a["source"])
    return list(groups.values())


def render_md(report: dict, table: dict) -> str:
    out = ["# Diagnostic cryptographique", "",
           f"Produit le {report['generated']} à partir de : {', '.join(report['inventories'])}.", "",
           "> Les tableaux sont calculés par `assess.py`. Les passages « À rédiger » restent à écrire.", "",
           "## Profils appliqués", "", "| Profil | Confiance | Réserve |", "| --- | --- | --- |"]
    for name in report["profiles"]:
        p = table["profiles"][name]
        out.append(f"| {p['title']} | {p['confidence']} | {p.get('caveat', '')} |")
    out += ["", "## Synthèse", "", "| Niveau | Actifs en production | Tests et code tiers |", "| --- | --- | --- |"]
    for level in ORDER:
        prod = report["summary"]["prod"].get(level, 0)
        other = report["summary"]["hors_prod"].get(level, 0)
        if prod or other:
            out.append(f"| {LABEL[level]} | {prod} | {other} |")
    out += ["", "À rédiger : trois phrases sur ce que ces chiffres veulent dire pour ce périmètre.", ""]

    prod = [a for a in report["assets"] if a["context"] == "prod"]
    todo = grouped([a for a in prod if a["level"] not in ("ok", "low")])
    out += ["## Priorités", "", "| # | Actif | Usage | Niveau | Règles | Vu par | Où |",
            "| --- | --- | --- | --- | --- | --- | --- |"]
    used: dict = {}
    for i, g in enumerate(todo, 1):
        a = g["asset"]
        for h in a["hits"]:
            used.setdefault(h["rule"], dict(h, count=0))["count"] += 1
        rules = ", ".join(h["rule"] for h in a["hits"] if h["level"] not in ("ok", "low")) or a["hits"][0]["rule"]
        merged = dict(a, occurrences=g["occurrences"])
        out.append(f"| {i} | {describe(a)} | {a['usage']} | {LABEL[a['level']]} | {rules} | "
                   f"{', '.join(g['sources'])} | {where(merged, 4)} |")
    if not todo:
        out.append("| - | Aucun actif à traiter | | | | | |")
    out += ["", "## Règles déclenchées", "", "| Règle | Niveau | Profil | Normatif | Constat | Action |",
            "| --- | --- | --- | --- | --- | --- |"]
    for rule, h in sorted(used.items(), key=lambda kv: ORDER.index(kv[1]["level"])):
        out.append(f"| {rule} | {LABEL[h['level']]} | {h['profile']} | {h['normative']} | {h['why']} | {h['action']} |")
    out.append("")
    expired = grouped([a for a in prod if a.get("expired")])
    if expired:
        out += ["## Certificats échus", "",
                "Leur niveau ci-dessus ne dit rien de leur échéance. Un certificat échu est soit encore servi "
                "(incident à traiter tout de suite), soit un reliquat à supprimer : dans les deux cas, pas un "
                "sujet de migration.", "", "| Certificat | Où |", "| --- | --- |"]
        out += [f"| {describe(g['asset'])} | {where(dict(g['asset'], occurrences=g['occurrences']))} |" for g in expired]
        out.append("")
    quiet = grouped([a for a in prod if a["level"] in ("ok", "low")])
    if quiet:
        out += ["## Conforme ou à faible enjeu", "", "| Actif | Usage | Niveau | Vu par | Où |", "| --- | --- | --- | --- | --- |"]
        out += [f"| {describe(g['asset'])} | {g['asset']['usage']} | {LABEL[g['asset']['level']]} | "
                f"{', '.join(g['sources'])} | {where(dict(g['asset'], occurrences=g['occurrences']))} |" for g in quiet]
        out.append("")
    other = grouped([a for a in report["assets"] if a["context"] != "prod"])
    if other:
        out += ["## Tests et code tiers", "", "Hors priorités ; à vérifier s'ils reflètent la production.", "",
                "| Actif | Contexte | Niveau | Où |", "| --- | --- | --- | --- |"]
        out += [f"| {describe(g['asset'])} | {g['asset']['context']} | {LABEL[g['asset']['level']]} | "
                f"{where(dict(g['asset'], occurrences=g['occurrences']))} |" for g in other]
        out.append("")
    if report.get("systems"):
        out += ["## Fiches par système", "",
                "Une ligne par système du registre : c'est la liste que demande l'inventaire (produit, responsable, "
                "usages) et la base du plan de traitement de ce qui ne peut pas migrer tout de suite.", "",
                "| Système | Produit et version | Responsable | Criticité | Actifs à traiter | Pire niveau | Algorithmes à traiter | Voie proposée |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |"]
        for sy in report["systems"]:
            out.append(f"| {sy['name']} | {sy.get('product') or 'à relever'} | {sy.get('owner') or 'à désigner'} | "
                       f"{sy['criticality']} | {sy['todo']} | {LABEL[sy['worst']]} | "
                       f"{', '.join(sy['algorithms']) or '-'} | {sy.get('path') or ('À rédiger' if sy['todo'] else '-')} |")
        if report["unattached"]:
            out += ["", f"{report['unattached']} emplacement(s) ne sont rattachés à aucun système du registre, par exemple "
                    f"{', '.join('`' + x + '`' for x in report['unattached_examples'])} : compléter le registre."]
        out.append("")
    out += ["## Sources des règles", ""]
    for name in report["profiles"]:
        for src in table["profiles"][name]["sources"]:
            out.append(f"- {name} : [{src['label']}]({src['url']}) ; lecture : {src['read']}")
    out += ["", f"Table de gravité : version {table['version']}. Les mentions « lecture » décrivent comment les auteurs "
            "de la table ont lu chaque source à cette date, pas une vérification faite pendant ce diagnostic.",
            "", "## Limites", "",
            "À rédiger : ce qui n'a pas été inventorié (dépôts, hôtes, HSM, archives), les outils absents, "
            "les constats « à qualifier ».", ""]
    if report["skipped_total"]:
        out.append(f"Composants hors périmètre asymétrique ignorés : {report['skipped_total']} "
                   f"(par exemple {', '.join(list(report['skipped'])[:5])}).")
    return "\n".join(out) + "\n"


def annotated_cbom(assets: list) -> dict:
    findings = []
    for a in assets:
        for o in a["occurrences"]:
            f = {k: v for k, v in a.items() if k not in ("occurrences", "hits", "priority")}
            f.update(location=o["location"], line=o.get("line"), detail=o.get("additionalContext"), rule=None)
            f.setdefault("source", "externe")
            findings.append(f)
    return pqclib.to_cbom(findings, tool="crypto-risk-report", target="inventaire fusionné")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("inventories", nargs="+", help="fichiers CBOM (CycloneDX JSON)")
    parser.add_argument("--out-dir", default="rapport-crypto")
    parser.add_argument("--profiles", default="socle,alerte-2026-12,quantique",
                        help="profils de data/severity.json, séparés par des virgules ; ajouter eidas pour un "
                             "périmètre de services de confiance")
    parser.add_argument("--registry", help="registre des systèmes (JSON, voir assets/registre.exemple.json) : "
                                           "produit, responsable, criticité, durée de vie des données")
    parser.add_argument("--table", default=os.path.join(HERE, "..", "data", "severity.json"))
    args = parser.parse_args(argv)
    table = read_json(args.table, "table de gravité")
    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    unknown = [p for p in profiles if p not in table["profiles"]]
    if unknown:
        parser.error(f"profil inconnu : {', '.join(unknown)} ; profils disponibles : {', '.join(table['profiles'])}")
    skipped: collections.Counter = collections.Counter()
    assets = []
    for path in args.inventories:
        assets.extend(load_assets(path, skipped))
    assets = merge(assets)
    if not assets:
        print("avertissement : aucun actif cryptographique lu dans les inventaires fournis ; "
              "le rapport sera vide. Vérifier les fichiers passés en argument.", file=sys.stderr)
    today = dt.date.today().isoformat()
    for a in assets:
        if a["kind"] == "certificate" and a.get("not_after") and str(a["not_after"])[:10] < today:
            a["expired"] = True
    systems = load_registry(args.registry)
    attach_systems(assets, systems)
    assets = assess(assets, table, profiles)
    summary = {"prod": collections.Counter(), "hors_prod": collections.Counter()}
    for a in assets:
        summary["prod" if a["context"] == "prod" else "hors_prod"][a["level"]] += 1
    report = {
        "generated": dt.date.today().isoformat(), "table_version": table["version"],
        "inventories": [os.path.basename(p) for p in args.inventories], "profiles": profiles,
        "summary": {k: dict(v) for k, v in summary.items()},
        "skipped": dict(skipped.most_common(20)), "skipped_total": sum(skipped.values()),
        "expired_certificates": sum(1 for a in assets if a.get("expired")),
        "assets": assets,
    }
    if systems:
        loose = [o["location"] for a in assets if a["context"] == "prod" for o in a["occurrences"] if not o.get("system")]
        report["unattached"], report["unattached_examples"] = len(loose), sorted(set(loose))[:3]
        report["systems"] = []
        for sy in systems:
            mine = [a for a in assets if sy["name"] in a.get("systems", []) and a["context"] == "prod"]
            todo = [a for a in mine if a["level"] not in ("ok", "low")]
            worst = min((a["level"] for a in mine), key=ORDER.index, default="ok")
            names = []
            for a in todo:
                if pqclib.asset_name(a) not in names:
                    names.append(pqclib.asset_name(a))
            report["systems"].append(dict({k: v for k, v in sy.items() if k != "match"}, todo=len(todo), worst=worst,
                                          algorithms=names[:8]))
    os.makedirs(args.out_dir, exist_ok=True)
    pqclib.write_json(report, os.path.join(args.out_dir, "rapport.json"))
    with open(os.path.join(args.out_dir, "rapport.md"), "w", encoding="utf-8") as fh:
        fh.write(render_md(report, table))
    pqclib.write_json(annotated_cbom(assets), os.path.join(args.out_dir, "inventaire.cbom.json"))
    print(json.dumps({"dossier": args.out_dir, "actifs": len(assets), "synthèse": report["summary"],
                      "ignorés_hors_périmètre": report["skipped_total"],
                      "certificats_échus": report["expired_certificates"],
                      "premières_priorités": [f"{LABEL[a['level']]} : {describe(a)} ({a['usage']})"
                                              for a in assets[:8]]}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
