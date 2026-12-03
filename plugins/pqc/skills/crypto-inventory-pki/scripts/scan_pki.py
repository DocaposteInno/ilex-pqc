#!/usr/bin/env python3
"""Inventorie certificats, clés et magasins de clés d'un dossier, et écrit un CBOM CycloneDX 1.7.

Usage : python scripts/scan_pki.py <dossier|fichier> [--pkcs11-listing liste.txt] --out inventaire-pki.cbom.json

Lit : certificats PEM et DER, clés publiques et privées PEM (type et taille seulement), clés
OpenSSH, known_hosts / authorized_keys, JWKS, métadonnées SAML, magasins Java JKS (certificats,
sans mot de passe), et une sortie de `pkcs11-tool -O`. Les PKCS#12 sont signalés sans être ouverts,
sauf avec --p12-password-env : leurs certificats sont alors extraits par `openssl pkcs12 -nokeys`.
Aucune valeur de clé privée n'est écrite ni hachée : une clé est identifiée par l'empreinte de sa
partie publique. Bibliothèque standard uniquement (OpenSSL seulement pour les PKCS#12).
"""

from __future__ import annotations

import argparse
import base64
import collections
import datetime as dt
import json
import os
import re
import struct
import subprocess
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
    detail = (f"{info['subject'] or '(sans nom)'} ; expire le {info['not_after']} ; "
              f"signé {pqclib.signature_name({'sig_' + k: v for k, v in info['signature'].items()})}")
    return pqclib.certificate_finding(info, source=SOURCE, location=location, detail=detail)


def key_finding(asset, location, detail, key_type="public", encrypted=False):
    """Constat de clé. `key_type` : private, public, ou request (clé publique d'une demande)."""
    extra = {"key_type": "public" if key_type == "request" else key_type}
    if encrypted:
        extra["encrypted"] = True
    return pqclib.finding(asset, source=SOURCE, location=location, kind="key", detail=detail, extra=extra)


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
                findings.append(key_finding(pqclib.parse_private_key_type(der), where, "clé privée PKCS#8 en clair", "private"))
            elif label == "OPENSSH PRIVATE KEY" and der:
                findings.append(key_finding(pqclib.openssh_private_key_type(der), where, "clé privée OpenSSH", "private",
                                            encrypted=b"bcrypt" in der[:64]))
            elif label in ("RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"):
                if der:
                    asset = pqclib.traditional_private_key_type(label, der)
                else:
                    asset = pqclib.classify(label.split()[0]) or pqclib._asset("UNKNOWN")
                findings.append(key_finding(asset, where, "clé privée" + ("" if der else " chiffrée"), "private",
                                            encrypted=not der))
            elif "PRIVATE KEY" in label:
                notes.append({"location": where, "note": "clé privée chiffrée : type illisible sans le mot de passe"})
            elif label == "CERTIFICATE REQUEST":
                _, vs, ve = pqclib.der_read(der)
                info = pqclib.der_children(der, vs, ve)[0]
                spki = pqclib.der_children(der, info[1], info[2])[2]
                findings.append(key_finding(pqclib.key_from_spki(der, spki[1], spki[2]), where, "demande de certificat", "request"))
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
            if raw:
                asset["key_id"] = pqclib.key_id(raw)
        elif kty in ("EC", "OKP") and crv:
            asset = dict(pqclib.classify(crv) or pqclib._asset("UNKNOWN", crv))
            try:  # même identifiant que le point d'un certificat ou d'une clé SSH
                x, y = (base64.urlsafe_b64decode(jwk[k] + "=" * (-len(jwk[k]) % 4)) if isinstance(jwk.get(k), str)
                        else b"" for k in ("x", "y"))
                if x:
                    asset["key_id"] = pqclib.key_id(b"\x04" + x + y if kty == "EC" else x)
            except ValueError:
                pass
        elif kty == "AKP":
            asset = pqclib.classify(str(jwk.get("alg"))) or pqclib._asset("UNKNOWN", str(jwk.get("alg")))
        elif kty == "oct":
            continue
        else:
            asset = pqclib._asset("UNKNOWN", str(kty))
        usage = {"sig": "signature", "enc": "encryption"}.get(jwk.get("use"))
        private = "d" in jwk
        f = key_finding(asset, f"{location}#{index + 1}",
                        f"{'clé privée JWK en clair' if private else 'JWK'} kid={jwk.get('kid', '?')}",
                        "private" if private else "public")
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
                           detail=f"{item['class']} ; usage : {usage or '?'}",
                           extra={"key_type": "private" if item["class"] == "Private" else "public"})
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


def scan_pkcs12(path: str, location: str, findings: list, notes: list, password_env: str):
    """Extrait les certificats d'un PKCS#12 avec OpenSSL ; les clés ne sortent jamais du fichier."""
    if password_env not in os.environ:
        notes.append({"location": location, "note": f"PKCS#12 non lu : la variable {password_env} n'est pas définie"})
        return
    out = b""
    for legacy in ([], ["-legacy"]):  # les magasins anciens (RC2, 3DES) demandent le fournisseur legacy
        try:
            proc = subprocess.run(["openssl", "pkcs12", "-in", path, "-nokeys", "-passin", "env:" + password_env] + legacy,
                                  capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            notes.append({"location": location, "note": f"PKCS#12 non lu : openssl indisponible ({exc})"})
            return
        if proc.returncode == 0:
            out = proc.stdout
            break
    if b"-----BEGIN " not in out:
        notes.append({"location": location, "note": "PKCS#12 non lu : mot de passe refusé ou format non pris en charge"})
        return
    scan_pem(out, location, findings, notes)
    notes.append({"location": location, "note": "PKCS#12 : certificats lus ; il contient d'ordinaire aussi la clé "
                                                "privée correspondante, protégée par le même mot de passe"})


def scan_file(path: str, location: str, findings: list, notes: list, p12_password_env=None):
    ext = os.path.splitext(path)[1].lower()
    if ext in OPAQUE_EXT:
        if OPAQUE_EXT[ext] == "PKCS#12" and p12_password_env:
            scan_pkcs12(path, location, findings, notes, p12_password_env)
        elif OPAQUE_EXT[ext]:
            notes.append({"location": location, "note": f"{OPAQUE_EXT[ext]} : contenu chiffré, non lu. "
                          "Pour un PKCS#12, relancer avec --p12-password-env VARIABLE (certificats seulement), "
                          "ou exporter les certificats vers un PEM."})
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
    parser.add_argument("--p12-password-env", metavar="VARIABLE",
                        help="nom de la variable d'environnement qui contient le mot de passe des PKCS#12 ; "
                             "leurs certificats sont alors lus avec `openssl pkcs12 -nokeys`")
    parser.add_argument("--out", default="inventaire-pki.cbom.json", help="fichier CBOM à écrire ('-' : sortie standard)")
    args = parser.parse_args(argv)
    if not args.target and not args.pkcs11_listing:
        parser.error("donner un dossier, un fichier ou --pkcs11-listing")
    findings, notes = [], []
    files = 0
    if args.target:
        if os.path.isfile(args.target):
            scan_file(args.target, os.path.basename(args.target), findings, notes, args.p12_password_env)
            files = 1
        elif os.path.isdir(args.target):
            for base, dirs, names in os.walk(args.target):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for name in sorted(names):
                    path = os.path.join(base, name)
                    if os.path.islink(path) or not os.path.isfile(path):
                        continue
                    files += 1
                    scan_file(path, os.path.relpath(path, args.target).replace(os.sep, "/"), findings, notes,
                              args.p12_password_env)
        else:
            parser.error(f"introuvable : {args.target}")
    for listing in args.pkcs11_listing:
        with open(listing, encoding="utf-8", errors="replace") as fh:
            hsm: list = []
            scan_pkcs11_listing(fh.read(), os.path.basename(listing), hsm)
            findings.extend(hsm)
    # Un certificat ou une clé présents à plusieurs endroits restent un seul actif : les certificats
    # sont regroupés par empreinte, les clés par l'empreinte de leur partie publique.
    target = os.path.basename(os.path.abspath(args.target)) if args.target else "hsm"
    pqclib.write_json(pqclib.to_cbom(findings, tool="crypto-inventory-pki", target=target), args.out)
    certs: dict = {}  # un exemplaire par certificat, le premier rencontré
    for f in findings:
        if f["kind"] == "certificate":
            certs.setdefault(f["sha256"], f)
    keys = [f for f in findings if f["kind"] in pqclib.KEY_KINDS]
    today = dt.date.today().isoformat()
    cert_keys = {f.get("key_id") for f in certs.values()} - {None}
    private_ids = {f.get("key_id") for f in keys if f.get("key_type") == "private"} - {None}
    summary = {
        "cbom": args.out, "fichiers_parcourus": files, "constats": len(findings),
        "certificats_distincts": len(certs),
        "exemplaires_de_certificats": sum(1 for f in findings if f["kind"] == "certificate"),
        "clés_distinctes": len({f.get("key_id") or f["location"] for f in keys}),
        "exemplaires_de_clés": len(keys),
        "par_famille": dict(collections.Counter(pqclib.asset_name(f) for f in findings).most_common()),
        "signatures_des_certificats_distincts": dict(collections.Counter(
            pqclib.signature_name(f) for f in certs.values()).most_common()),
        "certificats_échus": sorted(f"{f['location']} ({f['subject'] or 'sans nom'}, échu le {f['not_after']})"
                                    for f in certs.values() if f.get("not_after") and f["not_after"] < today),
        "clés_privées_en_clair": sorted({f["location"] for f in keys
                                         if f.get("key_type") == "private" and f["kind"] == "key"
                                         and not f.get("encrypted")}),
        "certificats_dont_la_clé_privée_est_présente": sorted(
            f["location"] for f in certs.values() if f.get("key_id") in private_ids),
        "clés_privées_sans_certificat": sorted(
            f["location"] for f in keys if f.get("key_type") == "private" and f["kind"] == "key"
            and f.get("key_id") and f["key_id"] not in cert_keys),
        "clés_privées_non_reliées": sorted(
            f["location"] for f in keys if f.get("key_type") == "private" and f["kind"] == "key" and not f.get("key_id")),
        "lecture": "Une clé privée est reliée à son certificat par l'empreinte de sa partie publique, lisible pour "
                   "RSA, EC (si le point public est dans le fichier), Ed25519 et les clés OpenSSH. Les clés "
                   "« non reliées » (ML-DSA, SLH-DSA, Ed448, clés chiffrées) sont à rapprocher à la main.",
        "non_lus": notes[:50],
    }
    if args.out != "-":
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
