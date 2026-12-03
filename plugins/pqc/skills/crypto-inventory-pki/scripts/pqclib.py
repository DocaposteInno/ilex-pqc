"""Bibliothèque commune des skills pqc : classement des algorithmes, lecture X.509, CBOM.

Copie identique dans chaque skill (une skill doit fonctionner seule) ; `tests/test_pqclib.py`
vérifie que les copies ne divergent pas. Bibliothèque standard uniquement, Python >= 3.9.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import re
import uuid

TOOL_VERSION = "0.1.1"
PROP = "ilex:pqc:"

# ---------------------------------------------------------------------------
# Classement : nom libre -> famille, paramètre, taille
# ---------------------------------------------------------------------------

CURVES = {
    "P-256": (256, r"prime256v1|secp256r1|nistp256|ecp256|p-?256(?!k)"),
    "P-384": (384, r"secp384r1|nistp384|ecp384|p-?384"),
    "P-521": (521, r"secp521r1|nistp521|ecp521|p-?521"),
    "P-224": (224, r"secp224r1|nistp224|p-?224"),
    "P-192": (192, r"prime192v1|secp192r1|nistp192|p-?192"),
    "secp256k1": (256, r"secp256k1|p-?256k"),
    "brainpoolP256r1": (256, r"brainpoolp256[rt]1"),
    "brainpoolP384r1": (384, r"brainpoolp384[rt]1"),
    "brainpoolP512r1": (512, r"brainpoolp512[rt]1"),
    "SM2": (256, r"sm2(p256v1)?|curvesm2"),
    "Curve25519": (255, r"curve25519|x25519|ed25519"),
    "Curve448": (448, r"curve448|x448|ed448"),
}
_CURVE_RE = [(name, bits, re.compile(pat)) for name, (bits, pat) in CURVES.items()]

SSH_DH_GROUPS = {"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}
JWT_CURVES = {"es256": "P-256", "es384": "P-384", "es512": "P-521", "es256k": "secp256k1"}


def _curve(text: str):
    for name, bits, rx in _CURVE_RE:
        if rx.search(text):
            return name, bits
    return None, None


def _asset(family, param=None, bits=None, usage=None, note=None):
    return {"family": family, "param": param, "bits": bits, "usage": usage, "note": note}


def classify(token: str):
    """Classe un nom d'algorithme (config, API, JWT, SSH, TLS). L'asymétrique l'emporte :
    « ecdsa-sha2-nistp256 » est ECDSA, pas SHA. Retourne None pour un nom qui n'est pas un
    algorithme connu ; l'appelant en fait un UNKNOWN là où un algorithme est attendu, afin
    qu'un inconnu ne passe jamais pour sûr."""
    raw = token.strip().strip("\"'`")
    t = raw.lower().replace("_", "-")
    if not t:
        return None

    # Hybrides d'échange de clés (classique + post-quantique).
    m = re.search(r"(x25519|x448|secp256r1|secp384r1|p-?256|p-?384|curvesm2)-?(ml-?kem|kyber)-?(512|768|1024)", t)
    if m:
        pre = "pré-standard (Kyber)" if m.group(2) == "kyber" else None
        return _asset("HYBRID-KEM", raw, None, "key-exchange", pre)
    m = re.search(r"ml-?kem-?(512|768|1024)-?(x25519|nistp256|nistp384|x448)", t)
    if m:
        return _asset("HYBRID-KEM", raw, None, "key-exchange")
    if "sntrup761" in t:
        return _asset("HYBRID-KEM", raw, None, "key-exchange", "sntrup761 : hors standards NIST")
    if re.search(r"ke\d-(ml-?kem|kyber)", t):
        return _asset("HYBRID-KEM", raw, None, "key-exchange")

    # Post-quantique.
    m = re.search(r"hash-?ml-?dsa", t)
    if m:
        return _asset("HASH-ML-DSA", raw, None, "signature")
    m = re.search(r"ml-?kem-?(512|768|1024)", t)
    if m:
        return _asset("ML-KEM", m.group(1), None, "key-exchange")
    m = re.search(r"ml-?dsa-?(44|65|87)", t)
    if m:
        return _asset("ML-DSA", m.group(1), None, "signature")
    if re.search(r"ml-?kem", t):
        return _asset("ML-KEM", None, None, "key-exchange")
    if re.search(r"ml-?dsa", t):
        return _asset("ML-DSA", None, None, "signature")
    if re.search(r"slh-?dsa|sphincs", t):
        return _asset("SLH-DSA", raw, None, "signature")
    if re.search(r"kyber", t):
        return _asset("PQ-PRESTANDARD", raw, None, "key-exchange", "Kyber : remplacé par ML-KEM")
    if re.search(r"dilithium", t):
        return _asset("PQ-PRESTANDARD", raw, None, "signature", "Dilithium : remplacé par ML-DSA")
    if re.search(r"\b(falcon|fn-?dsa)", t):
        return _asset("PQ-PRESTANDARD", raw, None, "signature", "FN-DSA : FIPS 206 non publié")
    if re.search(r"\bhqc|frodo|mceliece|bike\b|ntru", t):
        return _asset("PQ-PRESTANDARD", raw, None, "key-exchange", "hors FIPS 203")
    if re.search(r"\bhawk\b", t):
        return _asset("PQ-WITHDRAWN", raw, None, "signature", "HAWK : retiré du processus NIST")
    if re.search(r"\bxmss|\blms\b|\bhss\b", t):
        return _asset("STATEFUL-HBS", raw, None, "signature")

    # Classique.
    if re.search(r"bls12|bn254|bn256|alt-bn128|pairing", t):
        return _asset("PAIRING", raw, None, None)
    if re.fullmatch(r"(rs|ps)(256|384|512)", t):
        return _asset("RSA", None, None, "signature")
    if t in JWT_CURVES:
        name = JWT_CURVES[t]
        return _asset("ECDSA", name, CURVES[name][0], "signature")
    if t == "eddsa":
        return _asset("EdDSA", None, None, "signature")
    m = re.search(r"diffie-hellman-group(\d+)-", t)
    if m:
        return _asset("DH", f"group{m.group(1)}", SSH_DH_GROUPS.get(m.group(1)), "key-exchange")
    if "diffie-hellman-group-exchange" in t:
        return _asset("DH", "group-exchange", None, "key-exchange", "taille négociée")
    m = re.search(r"ffdhe(\d{4})|modp(\d{4})", t)
    if m:
        bits = int(m.group(1) or m.group(2))
        return _asset("DH", f"{bits}", bits, "key-exchange")
    if re.search(r"ssh-dss|\bdsa\b|\bdss\b", t) and "ecdsa" not in t:
        return _asset("DSA", None, None, "signature")
    if re.search(r"ed25519", t):
        return _asset("EdDSA", "Ed25519", 255, "signature")
    if re.search(r"ed448", t):
        return _asset("EdDSA", "Ed448", 448, "signature")
    if t == "xdh":
        return _asset("ECDH", None, None, "key-exchange", "X25519 ou X448")
    if re.search(r"x25519|curve25519", t):
        return _asset("ECDH", "Curve25519", 255, "key-exchange")
    if re.search(r"x448|curve448", t):
        return _asset("ECDH", "Curve448", 448, "key-exchange")
    name, bits = _curve(t)
    if re.search(r"ecdsa", t):
        return _asset("ECDSA", name, bits, "signature")
    if re.search(r"ecdh|ecies|ecmqv", t):
        return _asset("ECDH", name, bits, "key-exchange")
    if name:
        return _asset("EC", name, bits, None)
    m = re.search(r"rsa[^0-9]{0,6}(\d{4,5})\b", t)
    if m and "sha" not in t[m.start():m.start(1)]:
        return _asset("RSA", m.group(1), int(m.group(1)), None)
    if re.search(r"(?<![a-z])rsa|withrsa|rsassa|rsaes", t):
        usage = "signature" if re.search(r"sha|pss|sign|rsassa", t) else None
        return _asset("RSA", None, None, usage)
    if re.fullmatch(r"dhe?|diffie-?hellman.*|dh-?\d*", t):
        return _asset("DH", None, None, "key-exchange")
    if re.search(r"\bec\b|elliptic", t):
        return _asset("EC", None, None, None)
    return _classify_symmetric(t)


SYMMETRIC = [
    (r"(?<![a-z])aes[-_/ ]?(128|192|256)|aes(128|192|256)", "AES", None),
    (r"chacha20", "ChaCha20", 256),
    (r"3des|des-?ede3?|des-?cbc3|triple-?des|tdea|desede", "3DES", 112),
    (r"rc4|arcfour", "RC4", 128),
    (r"(?<![a-z0-9])des(?![a-z])", "DES", 56),
    (r"(?<![a-z])aes", "AES", None),
    (r"(?<![a-z])ecb(?![a-z])", "ECB", None),
]
_MODE = re.compile(r"(?<![a-z])(gcm|ccm|cbc|ctr|cfb|ofb|ecb)(?![a-z])")
HASHES = [
    (r"md5", "MD5", 128),
    (r"sha-?1(?!\d)|sha160", "SHA-1", 160),
    (r"sha3-?(224|256|384|512)", "SHA3", None),
    (r"sha-?2?[-_]?(224|256|384|512)|sha(224|256|384|512)", "SHA", None),
    (r"hs(256|384|512)$", "SHA", None),
]


def _classify_symmetric(t: str):
    """Chiffrement symétrique et hachage : familles SYM et HASH, la taille dans `bits`."""
    for pattern, name, bits in SYMMETRIC:
        m = re.search(pattern, t)
        if m:
            size = next((int(g) for g in m.groups() if g), bits)
            label = f"{name}-{size}" if name == "AES" and size else name
            mode = _MODE.search(t)
            asset = _asset("SYM", label, size, "symmetric")
            if mode:
                asset["mode"] = mode.group(1)
                if mode.group(1) == "ecb" and name != "ECB":
                    # ECB change le diagnostic quelle que soit la taille : il fait partie du nom.
                    asset["param"] = label + "-ECB"
                    asset["note"] = "mode ECB : chaque bloc est chiffré à l'identique"
            return asset
    for pattern, name, bits in HASHES:
        m = re.search(pattern, t)
        if m:
            size = next((int(g) for g in m.groups() if g), bits)
            label = f"{name}-{size}" if name in ("SHA", "SHA3") else name
            return _asset("HASH", label, size, "hash")
    return None


_SSH_SHA1 = re.compile(r"ssh-(rsa|dss)(-cert-v\d+@openssh\.com)?")


def weak_hash(token: str):
    """Hachage cassé porté par un nom d'algorithme asymétrique, ou None.

    « SHA1withRSA », « diffie-hellman-group14-sha1 » ou « ssh-rsa » (signature SHA-1 par
    définition) donnent SHA-1 ; « rsa-sha2-512 » ne donne rien. Sert à ne pas perdre le
    hachage quand l'asymétrique l'emporte dans le classement du nom.
    """
    t = token.strip().strip("\"'`").lower().replace("_", "-")
    if "md5" in t:
        return _asset("HASH", "MD5", 128, "hash")
    if re.search(r"sha-?1(?!\d)", t) or _SSH_SHA1.fullmatch(t):
        return _asset("HASH", "SHA-1", 160, "hash")
    return None


# ---------------------------------------------------------------------------
# Moteur de règles sur du texte (code source, fichiers de configuration)
# ---------------------------------------------------------------------------

LIST_SEP = re.compile(r"[\s:,;/]+")
PSEUDO = {"ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com",
          "kex-strict-c-v00@openssh.com", "default", "none"}


def compile_rules(rules: list) -> list:
    out = []
    for rule in rules:
        rule = dict(rule)
        rule["re"] = re.compile(rule["re"], rule.get("flags", 0))
        for key in ("near", "unless"):
            if rule.get(key):
                rule[key] = re.compile(rule[key])
        out.append(rule)
    return out


def scan_text(text: str, rules: list, *, source: str, location: str, context: str = "prod",
              skip_comments: bool = False):
    """Applique des règles compilées ligne par ligne. Retourne (constats, indices).

    Une règle donne l'algorithme par `alg` (fixe), par le groupe nommé `alg`, ou par le
    groupe `list` (valeur d'une directive, découpée). `near` cherche une taille ou une courbe
    dans les lignes voisines. `strict` classe UNKNOWN un nom non reconnu au lieu de l'ignorer.
    `symmetric` ne retient d'un nom que son chiffrement symétrique (suites TLS 1.2).
    `unless` est un motif cherché dans ce qui précède le constat sur la ligne ; s'il s'y trouve,
    le constat devient un indice : un algorithme cité dans une liste de refus n'est pas un usage.
    `split` redécoupe chaque nom (propositions strongSwan `aes128-sha256-x25519`) ; `asym_usage`
    donne l'usage des seuls algorithmes asymétriques ainsi trouvés.

    Dans une liste, un nom précédé de `-` ou `!` est un retrait : il n'est pas inventorié.
    Avec `removal_prefix` (OpenSSH), un `-` en tête retire toute la liste des valeurs par
    défaut : rien n'est inventorié et un indice renvoie à la sonde.
    """
    findings, hints = [], []
    lines = text.splitlines()
    for no, line in enumerate(lines, 1):
        line = line[:2000]
        if skip_comments and line.lstrip()[:1] in ("#", ";"):
            continue
        for rule in rules:
            for m in rule["re"].finditer(line):
                if rule.get("hint"):
                    hints.append({"location": location, "line": no, "hint": rule["hint"],
                                  "detail": line.strip()[:160]})
                    continue
                if rule.get("unless") and rule["unless"].search(line[:m.start()]):
                    hints.append({"location": location, "line": no, "detail": line.strip()[:160],
                                  "hint": f"« {m.group(0).strip()[:40]} » semble cité dans une liste de refus ou "
                                          "d'exclusion : non compté comme un usage, à relire."})
                    continue
                groups = m.groupdict()
                if groups.get("list"):
                    value = groups["list"].strip().strip("\"'")
                    if rule.get("removal_prefix") and value.startswith("-"):
                        hints.append({"location": location, "line": no, "detail": line.strip()[:160],
                                      "hint": "Directive de retrait (préfixe « - ») : ces algorithmes sont ôtés des "
                                              "valeurs par défaut du logiciel, qui ne sont pas écrites ici. "
                                              "Sonder le service pour connaître la liste effective."})
                        continue
                    tokens = LIST_SEP.split(value)
                    if rule.get("split"):
                        tokens = [part for tok in tokens for part in tok.split(rule["split"])]
                else:
                    tokens = [groups.get("alg") or rule.get("alg") or ""]
                for tok in tokens:
                    tok = tok.strip("\"'[]()")
                    if tok[:1] in ("-", "!"):
                        continue  # retrait explicite
                    tok = tok.strip("+^*?@")
                    if not tok or tok.lower() in PSEUDO:
                        continue
                    tok = rule.get("map", {}).get(tok.lower(), tok)
                    asset = _classify_symmetric(tok.lower()) if rule.get("symmetric") else classify(tok)
                    if asset is not None and rule.get("symmetric") and asset["family"] != "SYM":
                        asset = None
                    if asset is None:
                        if not rule.get("strict"):
                            continue
                        asset = _asset("UNKNOWN", tok)
                    asset = dict(asset)
                    if groups.get("bits"):
                        asset["bits"] = int(groups["bits"])
                        asset["param"] = groups["bits"]
                    elif rule.get("near") and asset["bits"] is None:
                        window = "\n".join([line[m.start():]] + lines[no:no + rule.get("window", 5)])
                        _apply_near(asset, rule["near"].search(window))
                    usage = rule.get("usage")
                    if rule.get("asym_usage") and asset["family"] not in ("SYM", "HASH"):
                        usage = rule["asym_usage"]
                    findings.append(finding(
                        asset, source=source, location=location, line=no, usage=usage,
                        kind=rule.get("kind", "algorithm"), context=context,
                        detail=line.strip()[:160], rule=rule["id"]))
                    digest = weak_hash(tok) if asset["family"] not in ("SYM", "HASH", "UNKNOWN") else None
                    if digest:
                        findings.append(finding(digest, source=source, location=location, line=no, context=context,
                                                detail=line.strip()[:160], rule=rule["id"]))
    return findings, hints


def _apply_near(asset: dict, match):
    if not match:
        return
    cap = next((g for g in match.groups() if g), None)
    if not cap:
        return
    if cap.isdigit():
        if asset["family"] in ("RSA", "DSA", "DH"):
            asset["bits"], asset["param"] = int(cap), cap
        elif asset["family"] == "SYM" and asset["bits"] is None and int(cap) in (128, 192, 256):
            base, ecb = (asset["param"][:-4], "-ECB") if asset["param"].endswith("-ECB") else (asset["param"], "")
            asset["bits"], asset["param"] = int(cap), f"{base}-{cap}{ecb}"
        return
    other = classify(cap)
    if other and other.get("param"):
        asset["param"], asset["bits"] = other["param"], other["bits"]
        if asset["family"] in ("EC", "UNKNOWN"):
            asset["family"] = other["family"]
            asset["usage"] = asset.get("usage") or other.get("usage")


# ---------------------------------------------------------------------------
# DER / X.509 minimal (sans dépendance, lit les OID post-quantiques)
# ---------------------------------------------------------------------------

_SIG = "2.16.840.1.101.3.4.3."
_SLH = ["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
        "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]

OIDS = {
    "1.2.840.113549.1.1.1": ("RSA", None, None),
    "1.2.840.113549.1.1.10": ("RSA", "PSS", None),
    "1.2.840.113549.1.1.4": ("RSA", None, "MD5"),
    "1.2.840.113549.1.1.5": ("RSA", None, "SHA-1"),
    "1.2.840.113549.1.1.11": ("RSA", None, "SHA-256"),
    "1.2.840.113549.1.1.12": ("RSA", None, "SHA-384"),
    "1.2.840.113549.1.1.13": ("RSA", None, "SHA-512"),
    "1.2.840.10045.2.1": ("EC", None, None),
    "1.2.840.10045.4.1": ("ECDSA", None, "SHA-1"),
    "1.2.840.10045.4.3.2": ("ECDSA", None, "SHA-256"),
    "1.2.840.10045.4.3.3": ("ECDSA", None, "SHA-384"),
    "1.2.840.10045.4.3.4": ("ECDSA", None, "SHA-512"),
    "1.2.840.10040.4.1": ("DSA", None, None),
    "1.2.840.10040.4.3": ("DSA", None, "SHA-1"),
    "2.16.840.1.101.3.4.3.2": ("DSA", None, "SHA-256"),
    "1.2.840.113549.1.3.1": ("DH", None, None),
    "1.3.101.110": ("ECDH", "Curve25519", None),
    "1.3.101.111": ("ECDH", "Curve448", None),
    "1.3.101.112": ("EdDSA", "Ed25519", None),
    "1.3.101.113": ("EdDSA", "Ed448", None),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM", "512", None),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM", "768", None),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM", "1024", None),
    _SIG + "17": ("ML-DSA", "44", None),
    _SIG + "18": ("ML-DSA", "65", None),
    _SIG + "19": ("ML-DSA", "87", None),
    _SIG + "32": ("HASH-ML-DSA", "44", None),
    _SIG + "33": ("HASH-ML-DSA", "65", None),
    _SIG + "34": ("HASH-ML-DSA", "87", None),
    "1.2.840.113549.1.9.16.3.17": ("STATEFUL-HBS", "HSS/LMS", None),
    "1.3.6.1.5.5.7.6.34": ("STATEFUL-HBS", "XMSS", None),
    "1.3.6.1.5.5.7.6.35": ("STATEFUL-HBS", "XMSS^MT", None),
}
for _i, _name in enumerate(_SLH):
    OIDS[_SIG + str(20 + _i)] = ("SLH-DSA", _name, None)
    OIDS[_SIG + str(35 + _i)] = ("HASH-SLH-DSA", _name, None)

CURVE_OIDS = {
    "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
    "1.3.132.0.33": "P-224", "1.2.840.10045.3.1.1": "P-192", "1.3.132.0.10": "secp256k1",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1", "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1", "1.2.156.10197.1.301": "SM2",
}
EKU = {"1.3.6.1.5.5.7.3.1": "serverAuth", "1.3.6.1.5.5.7.3.2": "clientAuth",
       "1.3.6.1.5.5.7.3.3": "codeSigning", "1.3.6.1.5.5.7.3.4": "emailProtection",
       "1.3.6.1.5.5.7.3.8": "timeStamping", "1.3.6.1.5.5.7.3.9": "OCSPSigning"}


class DerError(ValueError):
    pass


def der_read(data: bytes, pos: int = 0):
    """Lit un TLV. Retourne (tag, début_valeur, fin_valeur)."""
    if pos + 2 > len(data):
        raise DerError("DER tronqué")
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise DerError("longueur DER invalide")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > len(data):
        raise DerError("DER tronqué")
    return tag, pos, pos + length


def der_children(data: bytes, start: int, end: int):
    out = []
    pos = start
    while pos < end:
        tag, vs, ve = der_read(data, pos)
        out.append((tag, vs, ve))
        pos = ve
    return out


def der_oid(raw: bytes) -> str:
    if not raw:
        raise DerError("OID vide")
    parts = [min(raw[0] // 40, 2), raw[0] - 40 * min(raw[0] // 40, 2)]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _time(data, tag, vs, ve):
    text = data[vs:ve].decode("ascii", "replace")
    fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
    try:
        return dt.datetime.strptime(text, fmt).date().isoformat()
    except ValueError:
        return None


def _name(data, vs, ve):
    """Rend 'CN=..., O=...' (CN et O seulement, suffisant pour identifier)."""
    wanted = {"2.5.4.3": "CN", "2.5.4.10": "O"}
    parts = []
    for _, rs, re_ in der_children(data, vs, ve):
        for _, as_, ae in der_children(data, rs, re_):
            kids = der_children(data, as_, ae)
            if len(kids) == 2 and kids[0][0] == 0x06:
                key = wanted.get(der_oid(data[kids[0][1]:kids[0][2]]))
                if key:
                    parts.append(f"{key}={data[kids[1][1]:kids[1][2]].decode('utf-8', 'replace')}")
    return ", ".join(parts)


HASH_OIDS = {"1.3.14.3.2.26": "SHA-1", "2.16.840.1.101.3.4.2.1": "SHA-256",
             "2.16.840.1.101.3.4.2.2": "SHA-384", "2.16.840.1.101.3.4.2.3": "SHA-512"}


def _pss_hash(data, vs, ve):
    """Hachage d'une signature RSASSA-PSS, lu dans ses paramètres (SHA-1 si absent, RFC 4055)."""
    kids = der_children(data, vs, ve)
    if len(kids) < 2 or kids[1][0] != 0x30:
        return None
    for tag, ps, _pe in der_children(data, kids[1][1], kids[1][2]):
        if tag == 0xA0:
            _, hs, he = der_read(data, ps)
            oid, _ = _algorithm(data, hs, he)
            return HASH_OIDS.get(oid)
    return "SHA-1"


def _algorithm(data, vs, ve):
    """AlgorithmIdentifier -> (oid, curve_oid|None)."""
    kids = der_children(data, vs, ve)
    if not kids or kids[0][0] != 0x06:
        raise DerError("AlgorithmIdentifier invalide")
    oid = der_oid(data[kids[0][1]:kids[0][2]])
    curve = None
    if len(kids) > 1 and kids[1][0] == 0x06:
        curve = der_oid(data[kids[1][1]:kids[1][2]])
    return oid, curve


def key_id(material: bytes) -> str:
    """Identifiant d'une clé : SHA-256 de sa partie publique (module RSA, point, clé brute).

    Le même identifiant sort d'un certificat, d'un fichier PEM, d'une clé SSH ou d'un JWK :
    il relie une clé privée, sa clé publique et les certificats qui la portent.
    """
    return hashlib.sha256(material).hexdigest()


def ed25519_public(seed: bytes) -> bytes:
    """Clé publique Ed25519 d'une graine privée (RFC 8032). Sert seulement à calculer `key_id` :
    un PKCS#8 Ed25519 ne contient pas sa clé publique. La graine n'est ni écrite ni conservée."""
    p = 2**255 - 19
    d = -121665 * pow(121666, p - 2, p) % p

    def add(a, b):
        x1, y1, z1, t1 = a
        x2, y2, z2, t2 = b
        e, f = (y1 - x1) * (y2 - x2) % p, (y1 + x1) * (y2 + x2) % p
        g, h = 2 * t1 * t2 * d % p, 2 * z1 * z2 % p
        return (f - e) * (h - g) % p, (h + g) * (f + e) % p, (h - g) * (h + g) % p, (f - e) * (f + e) % p

    by = 4 * pow(5, p - 2, p) % p
    x2 = (by * by - 1) * pow(d * by * by + 1, p - 2, p) % p
    bx = pow(x2, (p + 3) // 8, p)
    if (bx * bx - x2) % p:
        bx = bx * pow(2, (p - 1) // 4, p) % p
    if bx & 1:
        bx = p - bx
    scalar = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little")
    scalar = (scalar & ((1 << 254) - 8)) | (1 << 254)
    acc, point = (0, 1, 1, 0), (bx, by, 1, bx * by % p)
    while scalar:
        if scalar & 1:
            acc = add(acc, point)
        point = add(point, point)
        scalar >>= 1
    zinv = pow(acc[2], p - 2, p)
    x, y = acc[0] * zinv % p, acc[1] * zinv % p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def key_from_spki(data, vs, ve):
    """SubjectPublicKeyInfo -> actif (family, param, bits)."""
    kids = der_children(data, vs, ve)
    oid, curve_oid = _algorithm(data, kids[0][1], kids[0][2])
    return _key_asset(oid, curve_oid, data, kids[1] if len(kids) > 1 else None)


def _key_asset(oid, curve_oid, data=None, bitstring=None):
    if oid not in OIDS:
        return _asset("UNKNOWN", f"oid:{oid}")
    family, param, _ = OIDS[oid]
    bits = None
    ident = key_id(data[bitstring[1] + 1:bitstring[2]]) if bitstring is not None and bitstring[0] == 0x03 else None
    if family == "EC":
        param = CURVE_OIDS.get(curve_oid, f"oid:{curve_oid}" if curve_oid else None)
        bits = CURVES[param][0] if param in CURVES else None
    elif family == "RSA" and bitstring is not None:
        try:  # BIT STRING -> SEQUENCE { modulus, exponent }
            _, ss, se = der_read(data, bitstring[1] + 1)
            mod = der_children(data, ss, se)[0]
            raw = data[mod[1]:mod[2]].lstrip(b"\x00")
            bits = len(raw) * 8 - (8 - raw[0].bit_length()) if raw else None
            param = str(bits) if bits else None
            ident = key_id(raw) if raw else ident
        except (DerError, IndexError):
            pass
    elif family in ("DSA", "DH") and data is not None:
        bits = None
    elif param in ("Ed25519", "Curve25519"):
        bits = 255
    elif param in ("Ed448", "Curve448"):
        bits = 448
    asset = _asset(family, param, bits)
    if ident:
        asset["key_id"] = ident
    return asset


def parse_certificate(der: bytes) -> dict:
    """Extrait d'un certificat X.509 ce qui sert au diagnostic. Lève DerError sinon."""
    tag, vs, ve = der_read(der)
    if tag != 0x30:
        raise DerError("pas une SEQUENCE")
    top = der_children(der, vs, ve)
    if len(top) < 3 or top[0][0] != 0x30:
        raise DerError("pas un certificat")
    tbs = der_children(der, top[0][1], top[0][2])
    i = 1 if tbs and tbs[0][0] == 0xA0 else 0
    if len(tbs) < i + 6:
        raise DerError("TBSCertificate incomplet")
    serial, _sig, issuer, validity, subject, spki = tbs[i:i + 6]
    times = der_children(der, validity[1], validity[2])
    sig_oid, _ = _algorithm(der, top[1][1], top[1][2])
    sig_family, sig_param, sig_hash = OIDS.get(sig_oid, ("UNKNOWN", f"oid:{sig_oid}", None))
    if sig_param == "PSS":
        try:
            sig_hash = _pss_hash(der, top[1][1], top[1][2])
        except (DerError, IndexError):
            sig_hash = None
    info = {
        "subject": _name(der, subject[1], subject[2]),
        "issuer": _name(der, issuer[1], issuer[2]),
        "serial": der[serial[1]:serial[2]].hex()[:40],
        "not_before": _time(der, *times[0]),
        "not_after": _time(der, *times[1]),
        "key": key_from_spki(der, spki[1], spki[2]),
        "signature": {"family": sig_family, "param": sig_param, "hash": sig_hash},
        "self_signed": der[subject[1]:subject[2]] == der[issuer[1]:issuer[2]],
        "ca": False, "eku": [], "qualified": False,
        "sha256": hashlib.sha256(der).hexdigest(),
    }
    for ext_block in tbs[i + 6:]:
        if ext_block[0] != 0xA3:
            continue
        _, es, ee = der_read(der, ext_block[1])
        for _, xs, xe in der_children(der, es, ee):
            kids = der_children(der, xs, xe)
            oid = der_oid(der[kids[0][1]:kids[0][2]])
            val = kids[-1]
            try:
                if oid == "2.5.29.19":
                    _, bs, be = der_read(der, val[1])
                    inner = der_children(der, bs, be)
                    info["ca"] = bool(inner and inner[0][0] == 0x01 and der[inner[0][1]] != 0)
                elif oid == "2.5.29.37":
                    _, bs, be = der_read(der, val[1])
                    for _, os_, oe in der_children(der, bs, be):
                        info["eku"].append(EKU.get(der_oid(der[os_:oe]), der_oid(der[os_:oe])))
                elif oid == "1.3.6.1.5.5.7.1.3":
                    info["qualified"] = b"\x04\x00\x8e\x46\x01\x01" in der[val[1]:val[2]]
            except (DerError, IndexError):
                continue
    return info


def parse_private_key_type(der: bytes):
    """PKCS#8 clair -> actif. Ne lit que l'identifiant d'algorithme, jamais la clé."""
    _, vs, ve = der_read(der)
    kids = der_children(der, vs, ve)
    if len(kids) >= 3 and kids[1][0] == 0x30:
        oid, curve_oid = _algorithm(der, kids[1][1], kids[1][2])
        asset = _key_asset(oid, curve_oid)
        if asset["family"] in ("RSA", "EC") and kids[2][0] == 0x04:
            try:
                inner = traditional_private_key_type(asset["family"], der[kids[2][1]:kids[2][2]])
                if asset["family"] == "RSA":
                    asset["param"], asset["bits"] = inner["param"], inner["bits"]
                if inner.get("key_id"):
                    asset["key_id"] = inner["key_id"]
            except (DerError, IndexError):
                pass
        elif asset["param"] == "Ed25519" and kids[2][0] == 0x04:
            seed = der[kids[2][1]:kids[2][2]]
            if len(seed) == 34 and seed[:2] == b"\x04\x20":
                asset["key_id"] = key_id(ed25519_public(seed[2:]))
        return asset
    raise DerError("pas un PKCS#8 clair")


def _ssh_string(blob: bytes, pos: int):
    if pos + 4 > len(blob):
        raise DerError("blob SSH tronqué")
    n = int.from_bytes(blob[pos:pos + 4], "big")
    if pos + 4 + n > len(blob):
        raise DerError("blob SSH tronqué")
    return blob[pos + 4:pos + 4 + n], pos + 4 + n


def ssh_public_blob(blob: bytes) -> dict:
    """Blob de clé publique SSH -> actif (type, et taille pour RSA)."""
    name, pos = _ssh_string(blob, 0)
    kind = name.decode("ascii", "replace")
    asset = classify(kind) or _asset("UNKNOWN", kind)
    asset = dict(asset, usage="signature")
    if kind == "ssh-rsa":
        _, pos = _ssh_string(blob, pos)
        modulus, _ = _ssh_string(blob, pos)
        modulus = modulus.lstrip(b"\x00")
        if modulus:
            asset["bits"] = len(modulus) * 8 - (8 - modulus[0].bit_length())
            asset["param"] = str(asset["bits"])
            asset["key_id"] = key_id(modulus)
    elif kind.startswith("ecdsa-sha2-"):
        _, pos = _ssh_string(blob, pos)
        point, _ = _ssh_string(blob, pos)
        asset["key_id"] = key_id(point)
    elif kind in ("ssh-ed25519", "ssh-ed448"):
        public, _ = _ssh_string(blob, pos)
        asset["key_id"] = key_id(public)
    return asset


def openssh_private_key_type(raw: bytes) -> dict:
    """Clé privée OpenSSH -> actif, lu dans la partie publique en clair du fichier."""
    magic = b"openssh-key-v1\x00"
    if not raw.startswith(magic):
        raise DerError("pas une clé OpenSSH")
    pos = len(magic)
    for _ in range(3):  # chiffrement, KDF, options
        _, pos = _ssh_string(raw, pos)
    pos += 4  # nombre de clés
    blob, _ = _ssh_string(raw, pos)
    return ssh_public_blob(blob)


def traditional_private_key_type(label: str, der: bytes) -> dict:
    """PEM « RSA/EC/DSA PRIVATE KEY » en clair -> actif (taille ou courbe seulement)."""
    _, vs, ve = der_read(der)
    kids = der_children(der, vs, ve)
    if label.startswith("RSA") and len(kids) > 1:
        raw = der[kids[1][1]:kids[1][2]].lstrip(b"\x00")
        bits = len(raw) * 8 - (8 - raw[0].bit_length()) if raw else None
        asset = _asset("RSA", str(bits) if bits else None, bits)
        if raw:
            asset["key_id"] = key_id(raw)  # le module est public
        return asset
    if label.startswith("EC"):
        asset = _asset("EC")
        for tag, s_, e_ in kids:
            if tag == 0xA0:
                _, os_, oe = der_read(der, s_)
                name = CURVE_OIDS.get(der_oid(der[os_:oe]))
                asset = dict(asset, param=name, bits=CURVES[name][0] if name in CURVES else None)
            elif tag == 0xA1:  # point public, facultatif
                _, bs, be = der_read(der, s_)
                asset["key_id"] = key_id(der[bs + 1:be])
        return asset
    if label.startswith("DSA") and len(kids) > 1:
        raw = der[kids[1][1]:kids[1][2]].lstrip(b"\x00")
        bits = len(raw) * 8 - (8 - raw[0].bit_length()) if raw else None
        return _asset("DSA", str(bits) if bits else None, bits)
    raise DerError("format de clé non reconnu")


PEM_RE = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", re.DOTALL)


def pem_blocks(data: bytes):
    """Itère (label, der|None, offset). der vaut None si le bloc est chiffré ou illisible."""
    for m in PEM_RE.finditer(data):
        label = m.group(1).decode()
        body = m.group(2)
        if b"ENCRYPTED" in body or b"Proc-Type" in body:
            yield label, None, m.start()
            continue
        try:
            yield label, base64.b64decode(b"".join(body.split())), m.start()
        except ValueError:
            yield label, None, m.start()


# ---------------------------------------------------------------------------
# Inventaire : constats -> CBOM CycloneDX 1.7
# ---------------------------------------------------------------------------

PRIMITIVE = {"signature": "signature", "key-exchange": "key-agree", "encryption": "pke",
             "symmetric": "block-cipher", "hash": "hash"}
CLASSICAL = {"RSA", "EC", "ECDSA", "ECDH", "EdDSA", "DH", "DSA", "PAIRING"}
KEY_KINDS = ("key", "hsm-key")
# Valeurs des énumérations CycloneDX 1.7 (cryptography-defs) pour ce que le plugin sait nommer.
FAMILY_ENUM = {"ECDH": "ECDH", "ECDSA": "ECDSA", "EdDSA": "EdDSA", "DSA": "DSA", "DH": "FFDH",
               "ML-KEM": "ML-KEM", "ML-DSA": "ML-DSA", "SLH-DSA": "SLH-DSA"}
SYM_ENUM = [("AES", "AES"), ("3DES", "3DES"), ("DES", "DES"), ("RC4", "RC4"), ("ChaCha20", "ChaCha20"),
            ("MD5", "MD5"), ("SHA-1", "SHA-1"), ("SHA3", "SHA-3"), ("SHA-", "SHA-2")]
CURVE_ENUM = {"P-192": "nist/P-192", "P-224": "nist/P-224", "P-256": "nist/P-256", "P-384": "nist/P-384",
              "P-521": "nist/P-521", "secp256k1": "secg/secp256k1", "SM2": "oscaa/SM2",
              "brainpoolP256r1": "brainpool/brainpoolP256r1", "brainpoolP384r1": "brainpool/brainpoolP384r1",
              "brainpoolP512r1": "brainpool/brainpoolP512r1", "Curve25519": "other/Curve25519",
              "Curve448": "other/Curve448", "Ed25519": "other/Ed25519", "Ed448": "other/Ed448"}
QUANTUM_LEVEL = {("ML-KEM", "512"): 1, ("ML-KEM", "768"): 3, ("ML-KEM", "1024"): 5,
                 ("ML-DSA", "44"): 2, ("ML-DSA", "65"): 3, ("ML-DSA", "87"): 5}
PROPERTIES = ("family", "param", "bits", "usage", "kind", "source", "context", "note", "mode",
              "key_id", "key_type", "not_before", "not_after", "subject", "issuer", "serial", "ca",
              "self_signed", "eku", "qualified", "sha256", "sig_family", "sig_param", "sig_hash",
              "exposure", "encrypted", "level")


def finding(asset: dict, *, source: str, location: str, line=None, usage=None, kind="algorithm",
            context=None, detail=None, rule=None, extra=None) -> dict:
    """Un constat : un actif cryptographique vu à un endroit."""
    out = {
        "family": asset["family"], "param": asset.get("param"), "bits": asset.get("bits"),
        "usage": usage or asset.get("usage") or "unknown", "kind": kind, "source": source,
        "location": location, "line": line, "context": context or "prod",
        "detail": detail, "rule": rule, "note": asset.get("note"),
    }
    for key in ("mode", "key_id"):
        if asset.get(key):
            out[key] = asset[key]
    if extra:
        out.update(extra)
    return out


def certificate_finding(info: dict, *, source: str, location: str, detail=None, extra=None) -> dict:
    """Constat pour un certificat lu par parse_certificate : sa clé, sa signature, ses dates."""
    fields = {k: info[k] for k in ("subject", "issuer", "serial", "not_before", "not_after", "ca",
                                   "self_signed", "eku", "qualified", "sha256")}
    fields.update(sig_family=info["signature"]["family"], sig_param=info["signature"]["param"],
                  sig_hash=info["signature"]["hash"])
    fields.update(extra or {})
    return finding(info["key"], source=source, location=location, usage="certificate", kind="certificate",
                   detail=detail or f"{info['subject'] or '(sans nom)'} ; expire le {info['not_after']}", extra=fields)


def asset_name(f: dict) -> str:
    param = f.get("param")
    if f["family"] in ("SYM", "HASH") and param:
        return str(param)
    return f"{f['family']}-{param}" if param else f["family"]


def signature_name(f: dict) -> str:
    """Nom de l'algorithme qui a signé un certificat : « RSA-SHA-256 », « ML-DSA-65 »."""
    return "-".join(str(x) for x in (f.get("sig_family"), f.get("sig_param"), f.get("sig_hash")) if x)


def _algorithm_properties(family, param, usage, mode=None, family_enum=None) -> dict:
    """Propriétés CycloneDX d'un algorithme, limitées à ce qui est connu avec certitude."""
    primitive = PRIMITIVE.get(usage, "unknown")
    if primitive == "unknown" and family in ("ECDSA", "EdDSA", "DSA", "ML-DSA", "SLH-DSA", "HASH-ML-DSA",
                                             "HASH-SLH-DSA", "STATEFUL-HBS"):
        primitive = "signature"
    elif primitive == "unknown" and family in ("ECDH", "DH"):
        primitive = "key-agree"
    if family in ("ML-KEM", "HYBRID-KEM"):
        primitive = "kem"
    elif family == "SYM" and (mode in ("gcm", "ccm") or "chacha20" in str(param).lower()):
        primitive = "ae"
    elif family == "SYM" and str(param) == "RC4":
        primitive = "stream-cipher"
    out = {"primitive": primitive}
    name = family_enum or FAMILY_ENUM.get(family) or next(
        (enum for prefix, enum in SYM_ENUM if family in ("SYM", "HASH") and str(param).startswith(prefix)), None)
    if name:
        out["algorithmFamily"] = name
    if param:
        out["parameterSetIdentifier"] = str(param)
    if family in ("EC", "ECDSA", "ECDH", "EdDSA") and param in CURVE_ENUM:
        out["ellipticCurve"] = CURVE_ENUM[param]
    if mode in ("cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"):
        out["mode"] = mode
    if family in CLASSICAL:
        out["nistQuantumSecurityLevel"] = 0
    elif (family, str(param)) in QUANTUM_LEVEL:
        out["nistQuantumSecurityLevel"] = QUANTUM_LEVEL[(family, str(param))]
    return out


def _ref(prefix: str, *parts) -> str:
    return prefix + "-" + hashlib.sha256(repr(parts).encode()).hexdigest()[:16]


def to_cbom(findings: list, *, tool: str, target: str) -> dict:
    """Regroupe les constats par actif et rend un CBOM CycloneDX 1.7.

    - un algorithme ou un réglage de protocole : `assetType: algorithm` ;
    - une clé (fichier, magasin, HSM) : `related-crypto-material`, identifiée par l'empreinte de
      sa partie publique quand elle est lisible, par son emplacement sinon ;
    - un certificat : `certificate`, nommé par son sujet, relié à sa clé publique et à
      l'algorithme qui l'a signé par `relatedCryptographicAssets`.
    Les composants créés seulement pour porter ces liens ont la propriété `ilex:pqc:derived` :
    ce ne sont pas des constats, les outils du plugin les ignorent à la lecture.
    """
    today = dt.date.today().isoformat()
    groups: dict = {}
    for f in findings:
        if f["kind"] in KEY_KINDS and f.get("key_id"):
            # Une clé identifiée est un seul actif, qu'elle soit vue en PEM, en SSH ou dans un JWKS.
            key = ("key", f["key_id"], f.get("key_type"), f["kind"], f["context"], f.get("exposure"))
        else:
            ident = f["location"] if f["kind"] in KEY_KINDS else f.get("sha256")
            key = (f["family"], f.get("param"), f["usage"], f["kind"], f["source"], f["context"],
                   ident, f.get("key_type"), f.get("exposure"))
        groups.setdefault(key, []).append(f)
    ordered = sorted(groups.items(), key=lambda kv: [str(x) for x in kv[0]])
    public_keys = {items[0]["key_id"]: _ref("crypto", key) for key, items in ordered
                   if items[0]["kind"] in KEY_KINDS and items[0].get("key_id") and items[0].get("key_type") != "private"}
    derived: dict = {}

    def algorithm_ref(family, param, usage, name, family_enum=None):
        ref = _ref("alg", name)
        derived.setdefault(ref, {
            "type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": _algorithm_properties(
                family, param, usage, family_enum=family_enum)},
            "properties": [{"name": PROP + "derived", "value": "true"}]})
        return ref

    def public_key_ref(f):
        if not f.get("key_id"):
            return None
        if f["key_id"] in public_keys:
            return public_keys[f["key_id"]]
        ref = _ref("key", f["key_id"])
        material = {"type": "public-key", "id": f["key_id"],
                    "fingerprint": {"alg": "SHA-256", "content": f["key_id"]},
                    "relatedCryptographicAssets": [
                        {"type": "algorithm", "ref": algorithm_ref(f["family"], f.get("param"), None, asset_name(f))}]}
        if f.get("bits"):
            material["size"] = int(f["bits"])
        derived.setdefault(ref, {
            "type": "cryptographic-asset", "bom-ref": ref, "name": asset_name(f),
            "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material},
            "properties": [{"name": PROP + "derived", "value": "true"}]})
        return ref

    components = []
    for key, items in ordered:
        first = items[0]
        name = asset_name(first)
        props = {k: first.get(k) for k in PROPERTIES}
        if props["usage"] == "unknown":
            props["usage"] = next((it["usage"] for it in items if it["usage"] != "unknown"), "unknown")
        modes = {it.get("mode") for it in items}
        mode = modes.pop() if len(modes) == 1 else None
        props["mode"] = mode
        if first["kind"] == "certificate":
            cert = {"subjectName": first.get("subject") or "", "issuerName": first.get("issuer") or "",
                    "certificateFormat": "X.509"}
            if first.get("serial"):
                cert["serialNumber"] = first["serial"]
            for field, prop in (("notValidBefore", "not_before"), ("notValidAfter", "not_after")):
                if first.get(prop):
                    cert[field] = first[prop] + "T00:00:00Z"
            if first.get("sha256"):
                cert["fingerprint"] = {"alg": "SHA-256", "content": first["sha256"]}
            if first.get("not_after"):
                cert["certificateState"] = [{"state": "deactivated" if first["not_after"] < today else "active"}]
            related = []
            ref = public_key_ref(first)
            if ref:
                related.append({"type": "publicKey", "ref": ref})
            if first.get("sig_family"):
                rsa = {"RSA": "RSASSA-PSS" if first.get("sig_param") == "PSS" else "RSASSA-PKCS1"}
                related.append({"type": "algorithm", "ref": algorithm_ref(
                    first["sig_family"], first.get("sig_param"), "signature", signature_name(first),
                    rsa.get(first["sig_family"]))})
            if related:
                cert["relatedCryptographicAssets"] = related
            crypto = {"assetType": "certificate", "certificateProperties": cert}
            title = first.get("subject") or name
        elif first["kind"] in KEY_KINDS:
            kinds = {"private": "private-key", "public": "public-key"}
            material = {"type": kinds.get(first.get("key_type"), "key")}
            if first.get("key_id"):
                material["id"] = first["key_id"]
                material["fingerprint"] = {"alg": "SHA-256", "content": first["key_id"]}
            if first.get("bits"):
                material["size"] = int(first["bits"])
            if first["kind"] == "hsm-key":
                material["securedBy"] = {"mechanism": "HSM"}
            elif first.get("key_type") == "private":
                material["securedBy"] = {"mechanism": "Software" if first.get("encrypted") else "None"}
            related = [{"type": "algorithm", "ref": algorithm_ref(first["family"], first.get("param"), None, name)}]
            if first.get("key_type") == "private" and first.get("key_id") in public_keys:
                related.append({"type": "publicKey", "ref": public_keys[first["key_id"]]})
            material["relatedCryptographicAssets"] = related
            crypto = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material}
            title = name
        else:
            crypto = {"assetType": "algorithm", "algorithmProperties": _algorithm_properties(
                first["family"], first.get("param"), first["usage"], mode)}
            title = name
        places: dict = {}
        for it in items:
            occ = places.setdefault((it["location"], it.get("line")), {"location": it["location"]})
            if it.get("line"):
                occ["line"] = it["line"]
            ctx = " | ".join(x for x in (it.get("rule"), it.get("detail")) if x)
            if ctx and ctx not in occ.get("additionalContext", ""):
                occ["additionalContext"] = " ; ".join(x for x in (occ.get("additionalContext"), ctx) if x)[:300]
        component = {
            "type": "cryptographic-asset", "bom-ref": _ref("crypto", key), "name": title,
            "cryptoProperties": crypto,
            "evidence": {"occurrences": list(places.values())},
            "properties": [{"name": PROP + k, "value": json.dumps(v) if isinstance(v, (list, bool))
                            else str(v)} for k, v in props.items() if v not in (None, "", [])],
        }
        if title != name:
            component["description"] = name
        components.append(component)
    components.extend(derived[ref] for ref in sorted(derived))
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.7",
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": tool,
                                      "version": TOOL_VERSION}]},
            "component": {"type": "application", "name": target, "bom-ref": "target"},
        },
        "components": components,
    }


def asset_names(bom: dict) -> list:
    """Noms d'actifs (« RSA-2048 ») des constats d'un CBOM, composants dérivés exclus."""
    out = []
    for comp in bom.get("components", []):
        props = {p["name"]: p.get("value") for p in comp.get("properties", [])}
        if props.get(PROP + "derived") != "true" and PROP + "family" in props:
            out.append(asset_name({"family": props[PROP + "family"], "param": props.get(PROP + "param")}))
    return out


def write_json(obj, path: str | None):
    text = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    if path and path != "-":
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text, end="")
