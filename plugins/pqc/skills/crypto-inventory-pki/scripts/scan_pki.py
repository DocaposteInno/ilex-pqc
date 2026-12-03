#!/usr/bin/env python3
"""Inventorie certificats, clés et magasins de clés d'un dossier, et écrit un CBOM CycloneDX 1.7.

Usage : python scripts/scan_pki.py <dossier|fichier> [--pkcs11-listing liste.txt] --out inventaire-pki.cbom.json

Lit : certificats PEM et DER, clés publiques et privées PEM (type et taille seulement), clés
OpenSSH, known_hosts / authorized_keys, JWKS, métadonnées SAML, magasins Java JKS (certificats,
sans mot de passe), et une sortie de `pkcs11-tool -O`. Signale sans les ouvrir les PKCS#12 et les clés
chiffrées. Aucune valeur de clé privée n'est écrite. Bibliothèque standard uniquement.
"""

from __future__ import annotations

import argparse
import base64
import collections
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqclib  # noqa: E402

SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", "proc", "sys", "dev"}
MAX_BYTES = 20_000_000
SSH_LINE = re.compile(
    rb"(?:^|\s)((?:ssh-|ecdsa-sha2-|sk-)[\w@.-]+)\s+(AAAA[A-Za-z0-9+/=]+)", re.M)
OPAQUE_EXT = {".p12": "PKCS#12", ".pfx": "PKCS#12", ".bks": "BouncyCastle BKS", ".kdbx": None}
SOURCE = "pki"


def cert_finding(der: bytes, location: str):
    info = pqclib.parse_certificate(der)
    key = info["key"]
    extra = {
        "subject": info["subject"], "issuer": info["issuer"], "not_before": info["not_before"],
        "not_after": info["not_after"], "ca": info["ca"], "self_signed": info["self_signed"],
        "eku": info["eku"], "qualified": info["qualified"], "sha256": info["sha256"],
        "sig_family": info["signature"]["family"], "sig_param": info["signature"]["param"],
        "sig_hash": info["signature"]["hash"],
    }
    detail = f"{info['subject'] or '(sans nom)'} ; expire le {info['not_after']} ; signé {info['signature']['family']}"
    return pqclib.finding(key, source=SOURCE, location=location, usage="certificate",
                          kind="certificate", detail=detail, extra=extra)


def key_finding(asset, location, detail, kind="key"):
    return pqclib.finding(asset, source=SOURCE, location=location, kind=kind, detail=detail)


def scan_pem(data: bytes, location: str, findings: list, notes: list):
    for index, (label, der, _) in enumerate(pqclib.pem_blocks(data)):
        where = f"{location}#{index + 1}"
        try:
            if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                findings.append(cert_finding(der, where))
            elif label == "PUBLIC KEY":
                _, vs, ve = pqclib.der_read(der)
                findings.append(key_finding(pqclib.key_from_spki(der, vs, ve), where, "clé publique"))
            elif label == "PRIVATE KEY" and der:
                findings.append(key_finding(pqclib.parse_private_key_type(der), where, "clé privée PKCS#8 en clair"))
            elif label == "OPENSSH PRIVATE KEY" and der:
                findings.append(key_finding(pqclib.openssh_private_key_type(der), where, "clé privée OpenSSH"))
            elif label in ("RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"):
                if der:
                    asset = pqclib.traditional_private_key_type(label, der)
                else:
                    asset = pqclib.classify(label.split()[0]) or pqclib._asset("UNKNOWN")
                findings.append(key_finding(asset, where, "clé privée" + ("" if der else " chiffrée")))
            elif "PRIVATE KEY" in label:
                notes.append({"location": where, "note": "clé privée chiffrée : type illisible sans le mot de passe"})
            elif label == "CERTIFICATE REQUEST":
                _, vs, ve = pqclib.der_read(der)
                info = pqclib.der_children(der, vs, ve)[0]
                spki = pqclib.der_children(der, info[1], info[2])[2]
                findings.append(key_finding(pqclib.key_from_spki(der, spki[1], spki[2]), where, "demande de certificat"))
        except (pqclib.DerError, IndexError, TypeError, ValueError) as exc:
            notes.append({"location": where, "note": f"bloc {label} illisible : {exc}"})


def scan_ssh_lines(data: bytes, location: str, findings: list):
    for index, m in enumerate(SSH_LINE.finditer(data)):
        try:
            asset = pqclib.ssh_public_blob(base64.b64decode(m.group(2)))
        except (ValueError, pqclib.DerError):
            continue
        findings.append(key_finding(asset, f"{location}#{index + 1}", "clé publique SSH"))


def scan_jwks(data: bytes, location: str, findings: list):
    try:
        doc = json.loads(data)
    except ValueError:
        return
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if keys is None and isinstance(doc, dict) and "kty" in doc:
        keys = [doc]
    for index, jwk in enumerate(keys or []):
        if not isinstance(jwk, dict):
            continue
        kty, crv = jwk.get("kty"), jwk.get("crv")
        if kty == "RSA" and isinstance(jwk.get("n"), str):
            raw = base64.urlsafe_b64decode(jwk["n"] + "=" * (-len(jwk["n"]) % 4)).lstrip(b"\x00")
            bits = len(raw) * 8 - (8 - raw[0].bit_length()) if raw else None
            asset = pqclib._asset("RSA", str(bits) if bits else None, bits)
        elif kty in ("EC", "OKP") and crv:
            asset = pqclib.classify(crv) or pqclib._asset("UNKNOWN", crv)
        elif kty == "AKP":
            asset = pqclib.classify(str(jwk.get("alg"))) or pqclib._asset("UNKNOWN", str(jwk.get("alg")))
        elif kty == "oct":
            continue
        else:
            asset = pqclib._asset("UNKNOWN", str(kty))
        usage = {"sig": "signature", "enc": "encryption"}.get(jwk.get("use"))
        f = key_finding(asset, f"{location}#{index + 1}", f"JWK kid={jwk.get('kid', '?')}")
        if usage:
            f["usage"] = usage
        findings.append(f)


def scan_jks(data: bytes, location: str, findings: list, notes: list):
    """Magasin Java JKS/JCEKS : les certificats y sont en clair."""
    pos = 12
    count = struct.unpack(">I", data[8:12])[0]

    def utf(p):
        n = struct.unpack(">H", data[p:p + 2])[0]
        return data[p + 2:p + 2 + n].decode("utf-8", "replace"), p + 2 + n

    def cert(p, alias):
        _, p = utf(p)
        n = struct.unpack(">I", data[p:p + 4])[0]
        findings.append(cert_finding(data[p + 4:p + 4 + n], f"{location}#{alias}"))
        return p + 4 + n

    try:
        for _ in range(count):
            tag = struct.unpack(">I", data[pos:pos + 4])[0]
            alias, pos = utf(pos + 4)
            pos += 8
            if tag == 1:
                n = struct.unpack(">I", data[pos:pos + 4])[0]
                pos += 4 + n
                chain = struct.unpack(">I", data[pos:pos + 4])[0]
                pos += 4
                for _ in range(chain):
                    pos = cert(pos, alias)
            elif tag == 2:
                pos = cert(pos, alias)
            else:
                notes.append({"location": location, "note": "entrée de clé secrète : lecture arrêtée, utiliser keytool -list -v"})
                break
    except (struct.error, pqclib.DerError, IndexError) as exc:
        notes.append({"location": location, "note": f"magasin JKS lu en partie : {exc}"})


def scan_pkcs11_listing(text: str, location: str, findings: list):
    """Sortie de `pkcs11-tool -O` : une clé par bloc « ... Key Object; TYPE »."""
    current = None
    for line in text.splitlines():
        m = re.match(r"(Private|Public) Key Object;\s*(\w+)(?:.*?(\d+)\s*bits)?", line)
        if m:
            asset = dict(pqclib.classify(m.group(2)) or pqclib._asset("UNKNOWN", m.group(2)))
            if m.group(3) and asset["family"] in ("RSA", "DSA", "DH"):
                asset["bits"], asset["param"] = int(m.group(3)), m.group(3)
            current = {"asset": asset, "class": m.group(1), "label": "", "usage": ""}
            findings.append(current)
            continue
        if current is None:
            continue
        m = re.match(r"\s+(label|Usage|EC_PARAMS):\s*(.*)", line)
        if not m:
            if line and not line.startswith(" "):
                current = None
            continue
        if m.group(1) == "label":
            current["label"] = m.group(2).strip()
        elif m.group(1) == "Usage":
            current["usage"] = m.group(2).strip()
        else:
            hexa = m.group(2).split()[0]
            try:
                raw = bytes.fromhex(hexa)
                name = pqclib.CURVE_OIDS.get(pqclib.der_oid(raw[2:]))
            except ValueError:
                name = None
            if name:
                current["asset"]["param"], current["asset"]["bits"] = name, pqclib.CURVES[name][0]
    # Une paire = un actif : la clé privée reprend la taille ou la courbe lue sur sa clé publique.
    public = {(i["label"], i["asset"]["family"]): i for i in findings if i["class"] == "Public"}
    paired = set()
    for item in findings:
        twin = public.get((item["label"], item["asset"]["family"]))
        if item["class"] == "Private" and twin is not None:
            if not item["asset"].get("param"):
                item["asset"]["param"], item["asset"]["bits"] = twin["asset"]["param"], twin["asset"]["bits"]
            paired.add(id(twin))
    out = []
    for item in findings:
        if id(item) in paired:
            continue
        usage = item["usage"]
        f = pqclib.finding(item["asset"], source="hsm", location=f"{location}#{item['label'] or '?'}", kind="hsm-key",
                           detail=f"{item['class']} ; usage : {usage or '?'}")
        if "sign" in usage or "verify" in usage:
            f["usage"] = "signature"
        elif "derive" in usage:
            f["usage"] = "key-exchange"
        elif "decrypt" in usage or "encrypt" in usage or "unwrap" in usage:
            f["usage"] = "encryption"
        out.append(f)
    findings[:] = out


SAML_CERT = re.compile(rb"<(?:\w+:)?X509Certificate>\s*([A-Za-z0-9+/=\s]+?)\s*</")


def scan_xml_certs(data: bytes, location: str, findings: list, notes: list):
    """Certificats sans armure PEM dans du XML : métadonnées SAML, signatures XML."""
    for index, m in enumerate(SAML_CERT.finditer(data)):
        try:
            findings.append(cert_finding(base64.b64decode(b"".join(m.group(1).split())), f"{location}#{index + 1}"))
        except (ValueError, pqclib.DerError, IndexError) as exc:
            notes.append({"location": f"{location}#{index + 1}", "note": f"certificat XML illisible : {exc}"})


def scan_file(path: str, location: str, findings: list, notes: list):
    ext = os.path.splitext(path)[1].lower()
    if ext in OPAQUE_EXT:
        if OPAQUE_EXT[ext]:
            notes.append({"location": location, "note": f"{OPAQUE_EXT[ext]} : contenu chiffré, non lu. "
                          "Exporter les certificats (sans les clés) vers un PEM puis relancer."})
        return
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return
    if not data:
        return
    head = data[:4]
    if head in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
        scan_jks(data, location, findings, notes)
    elif b"-----BEGIN " in data:
        scan_pem(data, location, findings, notes)
    elif head[:1] == b"\x30" and ext in (".der", ".cer", ".crt", ".cert"):
        try:
            findings.append(cert_finding(data, location))
        except (pqclib.DerError, IndexError) as exc:
            notes.append({"location": location, "note": f"DER illisible : {exc}"})
    elif ext in (".json", ".jwk", ".jwks") and b'"kty"' in data:
        scan_jwks(data, location, findings)
    if b"X509Certificate>" in data:
        scan_xml_certs(data, location, findings, notes)
    if b"AAAA" in data and b"\x00" not in data[:1024]:
        scan_ssh_lines(data, location, findings)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("target", nargs="?", help="dossier ou fichier à analyser")
    parser.add_argument("--pkcs11-listing", action="append", default=[],
                        help="fichier contenant la sortie de `pkcs11-tool -O` (répétable)")
    parser.add_argument("--out", default="inventaire-pki.cbom.json", help="fichier CBOM à écrire ('-' : sortie standard)")
    args = parser.parse_args(argv)
    if not args.target and not args.pkcs11_listing:
        parser.error("donner un dossier, un fichier ou --pkcs11-listing")
    findings, notes = [], []
    files = 0
    if args.target:
        if os.path.isfile(args.target):
            scan_file(args.target, os.path.basename(args.target), findings, notes)
            files = 1
        elif os.path.isdir(args.target):
            for base, dirs, names in os.walk(args.target):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for name in sorted(names):
                    path = os.path.join(base, name)
                    if os.path.islink(path) or not os.path.isfile(path):
                        continue
                    files += 1
                    scan_file(path, os.path.relpath(path, args.target).replace(os.sep, "/"), findings, notes)
        else:
            parser.error(f"introuvable : {args.target}")
    for listing in args.pkcs11_listing:
        with open(listing, encoding="utf-8", errors="replace") as fh:
            hsm: list = []
            scan_pkcs11_listing(fh.read(), os.path.basename(listing), hsm)
            findings.extend(hsm)
    # Un même certificat présent à plusieurs endroits reste un seul actif (regroupé par empreinte).
    target = os.path.basename(os.path.abspath(args.target)) if args.target else "hsm"
    pqclib.write_json(pqclib.to_cbom(findings, tool="crypto-inventory-pki", target=target), args.out)
    certs = [f for f in findings if f["kind"] == "certificate"]
    summary = {
        "cbom": args.out, "fichiers_parcourus": files, "constats": len(findings),
        "certificats": len({f["sha256"] for f in certs}),
        "par_type": dict(collections.Counter(f["kind"] for f in findings)),
        "par_famille": dict(collections.Counter(pqclib.asset_name(f) for f in findings).most_common()),
        "signatures_des_certificats": dict(collections.Counter(
            f"{f['sig_family']}{'-' + f['sig_param'] if f.get('sig_param') else ''}" for f in certs)),
        "clés_privées_en_clair": sorted({f["location"] for f in findings
                                         if f["kind"] == "key" and "clé privée" in (f.get("detail") or "")
                                         and "chiffrée" not in f["detail"]}),
        "non_lus": notes[:50],
    }
    if args.out != "-":
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
