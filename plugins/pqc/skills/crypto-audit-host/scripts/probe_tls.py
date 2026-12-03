#!/usr/bin/env python3
"""Teste quels groupes d'échange de clés TLS un serveur accepte, et lit sa chaîne de certificats.

Usage : python scripts/probe_tls.py hôte[:port] [...] --out inventaire-tls.cbom.json

Pour chaque groupe candidat, lance `openssl s_client` en n'offrant que ce groupe : le groupe est
compté comme accepté seulement si la poignée de main aboutit ET si le groupe négocié est celui
demandé. Exige un OpenSSL client >= 3.5 pour les groupes ML-KEM : sans lui, le résultat
post-quantique vaut « non testé », jamais « non supporté ».
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqclib  # noqa: E402

PQ_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
CLASSIC_GROUPS = ["X25519", "P-256", "P-384", "P-521", "X448", "ffdhe2048", "ffdhe3072"]
NEGOTIATED = re.compile(r"(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key):\s*([^\n]+)")
PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def run(openssl: list, args: list, timeout: float):
    try:
        proc = subprocess.run(openssl + args, input=b"", capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, "délai dépassé"
    except FileNotFoundError:
        return None, "openssl introuvable"
    return (proc.stdout + proc.stderr).decode("utf-8", "replace"), None


def client_capabilities(openssl: list, timeout: float):
    version, err = run(openssl, ["version"], timeout)
    if err:
        return None, [], err
    listing, _ = run(openssl, ["list", "-tls-groups"], timeout)
    if listing and "MLKEM" in listing.upper():
        known = [g for g in PQ_GROUPS if g.lower() in listing.lower()]
    else:  # OpenSSL 3.5.x : pas de `list -tls-groups`, mais les KEM sont listés
        kems, _ = run(openssl, ["list", "-kem-algorithms"], timeout)
        known = [g for g in PQ_GROUPS if kems and g.lower() in kems.lower()]
    return version.strip().splitlines()[0], known, None


def handshake(openssl, host, port, extra, timeout, starttls=None):
    args = ["s_client", "-connect", f"{host}:{port}", "-servername", host] + extra
    if starttls:
        args += ["-starttls", starttls]
    out, err = run(openssl, args, timeout)
    if err:
        return {"ok": False, "error": err}
    ok = "Cipher is (NONE)" not in out and ("New, TLS" in out or "Verification" in out) \
        and "BEGIN CERTIFICATE" in out
    group = NEGOTIATED.search(out)
    group = group_name(group.group(1)) if group else None
    proto = re.search(r"New, (TLSv[\d.]+|SSLv3)", out)
    sig = re.search(r"Peer signature type:\s*(\S+)", out)
    cipher = re.search(r"Cipher is (\S+)", out)
    return {"ok": ok, "group": group,
            "protocol": proto.group(1) if proto else None,
            "peer_signature": sig.group(1) if sig else None,
            "cipher": cipher.group(1) if cipher else None, "raw": out}


def openssl_error(raw: str) -> str:
    """Résume la sortie d'un `s_client` qui a échoué en une phrase lisible."""
    known = [("Connection refused", "connexion refusée (aucun service sur ce port)"),
             ("Name or service not known", "nom d'hôte introuvable"), ("getaddrinfo", "nom d'hôte introuvable"),
             ("No route to host", "hôte injoignable (pas de route)"), ("timed out", "délai dépassé"),
             ("wrong version number", "le service ne parle pas TLS sur ce port (essayer --starttls)"),
             ("handshake failure", "poignée de main refusée par le serveur"),
             ("alert protocol version", "version de protocole refusée par le serveur"),
             ("unexpected eof", "connexion fermée par le serveur pendant la poignée de main")]
    for needle, text in known:
        if needle.lower() in raw.lower():
            return text
    reasons = re.findall(r"error:[0-9A-Fa-f]+:[^:\n]*:[^:\n]*:([^:\n]+)", raw)
    return reasons[-1].strip() if reasons else "poignée de main non aboutie, sans message d'OpenSSL"


def group_name(line: str) -> str:
    """« ECDH, prime256v1, 256 bits » -> prime256v1 ; « DH, 2048 bits » -> ffdhe2048."""
    fields = [f.strip() for f in line.split(",")]
    if fields[0] == "ECDH" and len(fields) > 1:
        return fields[1]
    if fields[0] == "DH" and len(fields) > 1:
        return "ffdhe" + fields[1].split()[0]
    return fields[0]


def same_group(wanted: str, got: str | None) -> bool:
    if not got:
        return False
    norm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())  # noqa: E731
    aliases = {"p256": "prime256v1|secp256r1|p256", "p384": "secp384r1|p384", "p521": "secp521r1|p521"}
    w = norm(wanted)
    return bool(re.search(aliases.get(w, re.escape(w)), norm(got)))


def probe(openssl, target, timeout, starttls, exposure, pq_known, findings):
    host, _, port = target.rpartition(":") if ":" in target else (target, "", "443")
    target = f"{host}:{port}"
    base = handshake(openssl, host, port, ["-showcerts"], timeout, starttls)
    if not base["ok"]:
        return {"target": target, "status": "injoignable ou poignée de main refusée",
                "error": base.get("error") or openssl_error(base.get("raw") or "")}
    result = {"target": target, "status": "ok", "protocole_par_défaut": base["protocol"],
              "groupe_par_défaut": base["group"], "signature_serveur": base["peer_signature"],
              "groupes_acceptés": [], "groupes_refusés": [], "groupes_non_testés": []}

    def add(name, detail):
        asset = pqclib.classify(name) or pqclib._asset("UNKNOWN", name)
        findings.append(pqclib.finding(asset, source="tls", location=target, usage="key-exchange",
                                       kind="protocol", detail=detail, extra={"exposure": exposure}))

    for group in PQ_GROUPS + CLASSIC_GROUPS:
        if group in PQ_GROUPS and group not in pq_known:
            result["groupes_non_testés"].append(group)
            continue
        res = handshake(openssl, host, port, ["-tls1_3", "-groups", group], timeout, starttls)
        if res["ok"] and same_group(group, res["group"]):
            result["groupes_acceptés"].append(group)
            add(group, f"TLS 1.3 : groupe {group} accepté")
        else:
            result["groupes_refusés"].append(group)
    # Chiffrement symétrique : la suite négociée par défaut, puis AES-128 seul.
    result["suite_par_défaut"] = base["cipher"]
    suites = {base["cipher"]: "suite négociée par défaut"} if base["cipher"] else {}
    weak = handshake(openssl, host, port, ["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"], timeout, starttls)
    result["aes128_accepté"] = bool(weak["ok"])
    if weak["ok"]:
        suites.setdefault("TLS_AES_128_GCM_SHA256", "TLS 1.3 : suite AES-128 acceptée")
    for name, detail in suites.items():
        asset = pqclib.classify(name)
        if asset and asset["family"] == "SYM":
            findings.append(pqclib.finding(asset, source="tls", location=target, kind="protocol",
                                           detail=f"{detail} ({name})", extra={"exposure": exposure}))
    tls12 = handshake(openssl, host, port, ["-tls1_2"], timeout, starttls)
    result["tls1.2"] = bool(tls12["ok"])
    if tls12["ok"]:
        name = tls12["group"] or "RSA"
        add(name, f"TLS 1.2 accepté (échange {name}) : jamais hybride, un client peut s'y rabattre")
    result["tls1.3"] = bool(result["groupes_acceptés"]) or base["protocol"] == "TLSv1.3"

    certs = []
    for index, pem in enumerate(PEM_CERT.findall(base["raw"])):
        try:
            _, der, _ = next(pqclib.pem_blocks(pem.encode()))
            info = pqclib.parse_certificate(der)
        except (StopIteration, pqclib.DerError, IndexError):
            continue
        role = "feuille" if index == 0 else "intermédiaire ou racine"
        certs.append({"rôle": role, "sujet": info["subject"], "clé": pqclib.asset_name(info["key"]),
                      "signé_par": info["signature"]["family"], "expire": info["not_after"]})
        findings.append(pqclib.certificate_finding(
            info, source="tls", location=f"{target}#cert{index}",
            detail=f"{role} : {info['subject']} ; expire le {info['not_after']}", extra={"exposure": exposure}))
    result["certificats"] = certs
    pq = [g for g in result["groupes_acceptés"] if g in PQ_GROUPS]
    classic = [g for g in result["groupes_acceptés"] if g not in PQ_GROUPS]
    if result["groupes_non_testés"] and not pq:
        result["verdict"] = "échange post-quantique NON TESTÉ : client OpenSSL trop ancien (voir --openssl)"
    elif pq and (classic or result["tls1.2"]):
        result["verdict"] = ("hybride accepté, mais le serveur accepte encore le classique : "
                             "seuls les clients qui proposent l'hybride sont protégés")
    elif pq:
        result["verdict"] = "hybride seul"
    else:
        result["verdict"] = "aucun échange de clés post-quantique"
    result["authentification"] = ("classique" if all(
        c["clé"].split("-")[0] not in ("ML", "SLH") for c in certs) else "post-quantique au moins en partie")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("targets", nargs="+", help="hôte ou hôte:port (port 443 par défaut)")
    parser.add_argument("--out", default="inventaire-tls.cbom.json")
    parser.add_argument("--openssl", default="openssl",
                        help="commande OpenSSL à utiliser, par exemple un binaire 3.5 ou "
                             "'docker run --rm -i --network host <image avec openssl 3.5>'")
    parser.add_argument("--starttls", help="protocole STARTTLS (smtp, imap, postgres, ldap...)")
    parser.add_argument("--exposure", choices=["external", "internal"], default="internal")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    openssl = shlex.split(args.openssl)
    version, pq_known, err = client_capabilities(openssl, args.timeout)
    if err:
        print(json.dumps({"erreur": f"{err} ({args.openssl})"}, ensure_ascii=False))
        return 3
    findings, hosts = [], []
    for target in args.targets:
        hosts.append(probe(openssl, target, args.timeout, args.starttls, args.exposure, pq_known, findings))
    pqclib.write_json(pqclib.to_cbom(findings, tool="crypto-audit-host/probe_tls", target=",".join(args.targets)), args.out)
    print(json.dumps({"cbom": args.out, "client_openssl": version, "groupes_pq_testables": pq_known,
                      "hôtes": hosts}, indent=2, ensure_ascii=False))
    return 0 if all(h["status"] == "ok" for h in hosts) else 2


if __name__ == "__main__":
    sys.exit(main())
