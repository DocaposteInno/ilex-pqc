#!/usr/bin/env python3
"""Relève dans une capture réseau ce que les sessions TLS et SSH ont réellement négocié.

Usage : python scripts/scan_pcap.py capture.pcap [...] --out inventaire-trafic.cbom.json

Détection passive : aucune connexion n'est ouverte. Lit des fichiers pcap classiques
(`tcpdump -w`), reconstitue chaque flux TCP et y lit, en clair au début de la session :
- TLS : la version, la suite et le groupe d'échange de clés choisis par le serveur, et en
  TLS 1.2 la chaîne de certificats ;
- SSH : l'algorithme d'échange de clés retenu (le premier de la liste du client que le serveur
  connaît).
Chaque ligne donne les adresses des clients et leur nombre de sessions.
Ne lit aucune donnée applicative. Bibliothèque standard uniquement.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqclib  # noqa: E402

GROUPS = {
    23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "X25519", 30: "X448",
    256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192",
    512: "ML-KEM-512", 513: "ML-KEM-768", 514: "ML-KEM-1024",
    4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024",
    25497: "X25519Kyber768Draft00", 25498: "SecP256r1Kyber768Draft00",
}
SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xC02F: "ECDHE-RSA-AES128-GCM-SHA256", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305", 0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
    0xC013: "ECDHE-RSA-AES128-SHA", 0xC014: "ECDHE-RSA-AES256-SHA",
    0x009E: "DHE-RSA-AES128-GCM-SHA256", 0x009F: "DHE-RSA-AES256-GCM-SHA384",
    0x009C: "RSA-AES128-GCM-SHA256", 0x009D: "RSA-AES256-GCM-SHA384",
    0x002F: "RSA-AES128-SHA", 0x0035: "RSA-AES256-SHA", 0x003C: "RSA-AES128-SHA256",
    0x003D: "RSA-AES256-SHA256", 0x000A: "RSA-3DES-EDE-CBC-SHA",
}
VERSIONS = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0", 0x0300: "SSL 3.0"}
LINK_OFFSETS = {1: 14, 113: 16, 276: 20, 101: 0, 12: 0, 0: 4, 108: 4}
MAX_STREAM = 256 * 1024


def packets(path: str):
    """Itère (type de lien, octets) sur un fichier pcap classique."""
    with open(path, "rb") as fh:
        head = fh.read(24)
        if len(head) < 24:
            raise ValueError("fichier trop court")
        magic = head[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        elif magic == b"\x0a\x0d\x0d\x0a":
            raise ValueError("format pcapng : convertir avec `tcpdump -r capture.pcapng -w capture.pcap`")
        else:
            raise ValueError("ce n'est pas un fichier pcap")
        linktype = struct.unpack(endian + "I", head[20:24])[0] & 0xFFFF
        while True:
            record = fh.read(16)
            if len(record) < 16:
                return
            _, _, caplen, _ = struct.unpack(endian + "IIII", record)
            data = fh.read(caplen)
            if len(data) < caplen:
                return
            yield linktype, data


def tcp_segment(linktype: int, frame: bytes):
    """Trame -> (source, destination, numéro de séquence, drapeau SYN, charge utile) ou None."""
    offset = LINK_OFFSETS.get(linktype)
    if offset is None:
        return None
    if linktype == 1:
        ethertype = frame[12:14]
        while ethertype == b"\x81\x00":  # VLAN
            offset += 4
            ethertype = frame[offset - 2:offset]
    ip = frame[offset:]
    if len(ip) < 20:
        return None
    version = ip[0] >> 4
    if version == 4:
        ihl = (ip[0] & 0x0F) * 4
        if ip[9] != 6:
            return None
        total = struct.unpack(">H", ip[2:4])[0]
        src, dst = ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20]))
        tcp = ip[ihl:total] if total >= ihl else ip[ihl:]
    elif version == 6:
        if ip[6] != 6 or len(ip) < 40:
            return None
        src, dst = ip[8:24].hex(), ip[24:40].hex()
        tcp = ip[40:40 + struct.unpack(">H", ip[4:6])[0]]
    else:
        return None
    if len(tcp) < 20:
        return None
    sport, dport, seq = struct.unpack(">HHI", tcp[:8])
    data_offset = (tcp[12] >> 4) * 4
    return (src, sport), (dst, dport), seq, bool(tcp[13] & 0x02), tcp[data_offset:]


def streams(paths: list):
    """Reconstitue le début de chaque demi-flux TCP : {(source, destination): octets}."""
    segments: dict = collections.defaultdict(dict)
    for path in paths:
        for linktype, frame in packets(path):
            try:
                seg = tcp_segment(linktype, frame)
            except (IndexError, struct.error):
                continue
            if seg is None:
                continue
            src, dst, seq, syn, payload = seg
            flow = segments[(src, dst)]
            if syn:
                flow["isn"] = seq + 1
            if payload and seq not in flow:
                flow[seq] = payload
    out = {}
    for key, flow in segments.items():
        isn = flow.pop("isn", None)
        if not flow:
            continue
        expected = isn if isn is not None else min(flow)
        data = b""
        while expected in flow and len(data) < MAX_STREAM:
            chunk = flow[expected]
            data += chunk
            expected = (expected + len(chunk)) & 0xFFFFFFFF
        if data:
            out[key] = data
    return out


def tls_handshakes(stream: bytes):
    """Messages de poignée de main en clair d'un demi-flux TLS : [(type, corps)]."""
    pos, buf = 0, b""
    while pos + 5 <= len(stream):
        kind, _, length = struct.unpack(">BHH", stream[pos:pos + 5])
        if kind not in (20, 21, 22, 23) or length > 16640:
            break
        if kind == 22:
            buf += stream[pos + 5:pos + 5 + length]
        elif kind == 23 or (kind == 20 and not _only_retry(buf)):
            break  # la suite est chiffrée
        # Après un HelloRetryRequest, le serveur envoie un ChangeCipherSpec de compatibilité
        # puis son vrai ServerHello, encore en clair : on continue la lecture.
        pos += 5 + length
    messages, pos = [], 0
    while pos + 4 <= len(buf):
        size = int.from_bytes(buf[pos + 1:pos + 4], "big")
        messages.append((buf[pos], buf[pos + 4:pos + 4 + size]))
        pos += 4 + size
    return messages


HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def _only_retry(buf: bytes) -> bool:
    """Vrai si la poignée de main lue jusqu'ici ne contient qu'un HelloRetryRequest."""
    if len(buf) < 38 or buf[0] != 2:
        return False
    size = int.from_bytes(buf[1:4], "big")
    return buf[6:38] == HRR_RANDOM and len(buf) <= 4 + size


def parse_server_hello(body: bytes) -> dict:
    version = struct.unpack(">H", body[:2])[0]
    pos = 34
    pos += 1 + body[pos]
    suite = struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 3
    info = {"version": version, "suite": suite, "group": None, "retry": body[2:34].hex().startswith("cf21ad74e59a6111")}
    if pos + 2 <= len(body):
        end = pos + 2 + struct.unpack(">H", body[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= end:
            ext, size = struct.unpack(">HH", body[pos:pos + 4])
            value = body[pos + 4:pos + 4 + size]
            if ext == 43 and size >= 2:
                info["version"] = struct.unpack(">H", value[:2])[0]
            elif ext == 51 and size >= 2:
                info["group"] = struct.unpack(">H", value[:2])[0]
            pos += 4 + size
    return info


def tls_session(server_stream: bytes):
    """Demi-flux du serveur -> session TLS observée, ou None."""
    hello, certs, kex_group, retried = None, [], None, None
    for kind, body in tls_handshakes(server_stream):
        try:
            if kind == 2:
                parsed = parse_server_hello(body)
                if parsed["retry"]:
                    retried = parsed["group"]
                elif hello is None:
                    hello = parsed
            elif kind == 11 and hello and hello["version"] < 0x0304:
                pos = 3
                while pos + 3 <= len(body):
                    size = int.from_bytes(body[pos:pos + 3], "big")
                    certs.append(body[pos + 3:pos + 3 + size])
                    pos += 3 + size
            elif kind == 12 and body[:1] == b"\x03":
                kex_group = struct.unpack(">H", body[1:3])[0]
        except (IndexError, struct.error):
            continue
    if hello is None:
        return None
    suite = SUITES.get(hello["suite"], f"suite-0x{hello['suite']:04X}")
    group_id = hello["group"] if hello["group"] is not None else kex_group
    if group_id is not None:
        group = GROUPS.get(group_id, f"groupe-{group_id}")
    elif suite.startswith("RSA-"):
        group = "RSA"  # transport de clé RSA : aucune confidentialité persistante
    elif suite.startswith("DHE-"):
        group = "DH"
    else:
        group = None
    return {"version": VERSIONS.get(hello["version"], hex(hello["version"])), "suite": suite,
            "group": group, "certs": certs, "retry": retried is not None}


def ssh_kexinit(stream: bytes):
    """Demi-flux SSH -> listes annoncées dans KEXINIT, ou None."""
    end = stream.find(b"\n")
    if not stream.startswith(b"SSH-") or end < 0:
        return None
    pos = end + 1
    for _ in range(4):
        if pos + 6 > len(stream):
            return None
        length = int.from_bytes(stream[pos:pos + 4], "big")
        payload = stream[pos + 5:pos + 4 + length - stream[pos + 4]]
        if payload[:1] == b"\x14":
            lists, p = [], 17
            for _ in range(10):
                n = int.from_bytes(payload[p:p + 4], "big")
                lists.append([x for x in payload[p + 4:p + 4 + n].decode("ascii", "replace").split(",") if x])
                p += 4 + n
            return lists
        pos += 4 + length
    return None


def first_common(client: list, server: list):
    return next((name for name in client if name in server and name.lower() not in pqclib.PSEUDO), None)


def analyse(paths: list):
    flows = streams(paths)
    sessions: collections.Counter = collections.Counter()
    clients: dict = collections.defaultdict(collections.Counter)
    certs: dict = {}
    unread: collections.Counter = collections.Counter()
    retries: collections.Counter = collections.Counter()
    for (src, dst), data in flows.items():
        server = f"{src[0]}:{src[1]}"
        if data[:1] == b"\x16":
            session = tls_session(data)
            if session is None and data[5:6] == b"\x02":
                unread[server] += 1  # un ServerHello est là, mais la session n'a pas pu être lue
            if session:
                if session["retry"]:
                    retries[server] += 1
                key = (server, "tls", session["version"], session["group"], session["suite"])
                sessions[key] += 1
                clients[key][dst[0]] += 1
                for index, der in enumerate(session["certs"]):
                    certs.setdefault((server, index), der)
        elif data.startswith(b"SSH-") and (dst, src) in flows and src[1] < dst[1]:
            mine, theirs = ssh_kexinit(data), ssh_kexinit(flows[(dst, src)])
            if mine and theirs:
                key = (server, "ssh", "SSH 2", first_common(theirs[0], mine[0]), first_common(theirs[3], mine[3]))
                sessions[key] += 1
                clients[key][dst[0]] += 1
    return sessions, clients, certs, len(flows), unread, retries


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("captures", nargs="+", help="fichiers pcap (tcpdump -w)")
    parser.add_argument("--out", default="inventaire-trafic.cbom.json")
    parser.add_argument("--exposure", choices=["external", "internal"], default="internal")
    args = parser.parse_args(argv)
    try:
        sessions, clients, certs, flow_count, unread, retries = analyse(args.captures)
    except (OSError, ValueError) as exc:
        print(json.dumps({"erreur": str(exc)}, ensure_ascii=False))
        return 3
    findings, rows = [], []
    for (server, proto, version, group, suite), count in sorted(sessions.items(), key=lambda kv: -kv[1]):
        kex = pqclib.classify(group) if group else None
        post_quantum = bool(kex and kex["family"] in ("HYBRID-KEM", "ML-KEM"))
        rows.append({"serveur": server, "protocole": version, "échange_de_clés": group or "non lu",
                     "chiffrement": suite, "sessions": count, "post_quantique": post_quantum,
                     "clients": dict(clients[(server, proto, version, group, suite)].most_common(20))})
        extra = {"exposure": args.exposure}
        if group:
            asset = kex or pqclib._asset("UNKNOWN", group)
            findings.append(pqclib.finding(asset, source="trafic", location=server, usage="key-exchange", kind="protocol",
                                           detail=f"{count} session(s) {version} observée(s) avec {group}", extra=extra))
        if suite:
            sym = pqclib._classify_symmetric(suite.lower().replace("_", "-"))
            if sym and sym["family"] == "SYM":
                findings.append(pqclib.finding(sym, source="trafic", location=server, kind="protocol",
                                               detail=f"{count} session(s) {version} avec {suite}", extra=extra))
    for (server, index), der in certs.items():
        try:
            info = pqclib.parse_certificate(der)
        except (pqclib.DerError, IndexError):
            continue
        findings.append(pqclib.finding(
            info["key"], source="trafic", location=f"{server}#cert{index}", usage="certificate", kind="certificate",
            detail=f"{info['subject']} ; expire le {info['not_after']}",
            extra={"subject": info["subject"], "issuer": info["issuer"], "not_before": info["not_before"],
                   "not_after": info["not_after"], "ca": info["ca"], "self_signed": info["self_signed"], "eku": info["eku"],
                   "qualified": info["qualified"], "sha256": info["sha256"], "sig_family": info["signature"]["family"],
                   "sig_param": info["signature"]["param"], "sig_hash": info["signature"]["hash"], "exposure": args.exposure}))
    pqclib.write_json(pqclib.to_cbom(findings, tool="crypto-audit-host/scan_pcap", target=",".join(os.path.basename(c) for c in args.captures)), args.out)
    total = sum(r["sessions"] for r in rows)
    classical = sum(r["sessions"] for r in rows if not r["post_quantique"])
    print(json.dumps({
        "cbom": args.out, "flux_tcp": flow_count, "sessions_lues": total,
        "sessions_non_lues": sum(unread.values()), "sessions_non_lues_par_serveur": dict(unread),
        "sessions_avec_nouvelle_tentative": dict(retries),
        "sessions_sans_post_quantique": classical,
        "clients_sans_post_quantique": dict(sum((collections.Counter(r["clients"]) for r in rows if not r["post_quantique"]),
                                                collections.Counter()).most_common(50)),
        "par_serveur": rows,
        "lecture": "sessions_non_lues : réponse du serveur présente mais tronquée ou illisible, à recapturer. "
                   "sessions_avec_nouvelle_tentative : le serveur a refusé le premier groupe du client "
                   "(HelloRetryRequest), signe fréquent d'un client hybride face à un serveur classique.",
        "limites": "Seul le début en clair de chaque session est lu ; QUIC, IPsec et les sessions dont la capture "
                   "n'a pas le début ne sont pas vus. En TLS 1.3, les certificats sont chiffrés : les sonder.",
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
