#!/usr/bin/env python3
"""Lit les algorithmes qu'un serveur SSH annonce (échange de clés, clés d'hôte), sans s'authentifier.

Usage : python scripts/probe_ssh.py hôte[:port] [...] --out inventaire-ssh.cbom.json

Ouvre une connexion, échange les bannières et lit le message KEXINIT du serveur (RFC 4253),
puis ferme. Aucune tentative de connexion ni d'authentification. Bibliothèque standard uniquement.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqclib  # noqa: E402

FIELDS = ["kex_algorithms", "server_host_key_algorithms", "cipher_c2s", "cipher_s2c",
          "mac_c2s", "mac_s2c", "compression_c2s", "compression_s2c", "languages_c2s", "languages_s2c"]


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connexion fermée par le serveur")
        buf += chunk
    return buf


def kexinit(host: str, port: int, timeout: float = 8.0) -> dict:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        # Notre bannière d'abord (RFC 4253 le permet) : un service qui n'est pas SSH répond ou
        # ferme tout de suite, au lieu de nous laisser attendre le délai.
        sock.sendall(b"SSH-2.0-ilex_pqc_probe\r\n")
        banner = b""
        for _ in range(20):  # des lignes d'accueil peuvent précéder la bannière
            line = b""
            while not line.endswith(b"\n") and len(line) < 512:
                line += _recv_exact(sock, 1)
                if line[-1] < 9 or (len(line) <= 4 and line[-1] > 126):  # octets de contrôle : protocole binaire
                    raise ConnectionError("le service ne parle pas SSH sur ce port")
            if line.startswith(b"SSH-"):
                banner = line.strip()
                break
        if not banner:
            raise ConnectionError("pas de bannière SSH")
        for _ in range(5):
            length = int.from_bytes(_recv_exact(sock, 4), "big")
            if not 2 <= length <= 256 * 1024:
                raise ConnectionError("paquet SSH invalide")
            packet = _recv_exact(sock, length)
            payload = packet[1:length - packet[0]]
            if payload[:1] == b"\x14":
                pos = 17
                out = {"banner": banner.decode("ascii", "replace")}
                for field in FIELDS:
                    n = int.from_bytes(payload[pos:pos + 4], "big")
                    names = payload[pos + 4:pos + 4 + n].decode("ascii", "replace")
                    out[field] = [x for x in names.split(",") if x]
                    pos += 4 + n
                return out
        raise ConnectionError("KEXINIT non reçu")


def findings_for(target: str, data: dict, exposure: str):
    out = []

    def weak(name, what):
        digest = pqclib.weak_hash(name)
        if digest:
            out.append(pqclib.finding(digest, source="ssh", location=target, kind="protocol",
                                      detail=f"{what} {name} : repose sur {digest['param']}", extra={"exposure": exposure}))

    kex = [k for k in data["kex_algorithms"] if k.lower() not in pqclib.PSEUDO]
    for position, name in enumerate(kex):
        asset = pqclib.classify(name) or pqclib._asset("UNKNOWN", name)
        detail = f"échange de clés {name} (préférence serveur n° {position + 1} sur {len(kex)})"
        out.append(pqclib.finding(asset, source="ssh", location=target, usage="key-exchange",
                                  kind="protocol", detail=detail, extra={"exposure": exposure}))
        weak(name, "échange de clés")
    for name in data["server_host_key_algorithms"]:
        weak(name, "clé d'hôte")
        asset = pqclib.classify(name) or pqclib._asset("UNKNOWN", name)
        out.append(pqclib.finding(asset, source="ssh", location=target, usage="signature",
                                  kind="protocol", detail=f"clé d'hôte {name}", extra={"exposure": exposure}))
    for field, label in (("cipher_s2c", "chiffrement"), ("mac_s2c", "intégrité")):
        for name in data[field]:
            asset = pqclib.classify(name)
            if asset and asset["family"] in ("SYM", "HASH"):
                out.append(pqclib.finding(asset, source="ssh", location=target, kind="protocol",
                                          detail=f"{label} {name}", extra={"exposure": exposure}))
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("targets", nargs="+", help="hôte ou hôte:port (port 22 par défaut)")
    parser.add_argument("--out", default="inventaire-ssh.cbom.json")
    parser.add_argument("--exposure", choices=["external", "internal"], default="internal",
                        help="le service est-il joignable depuis Internet ?")
    parser.add_argument("--timeout", type=float, default=8.0)
    args = parser.parse_args(argv)
    findings, report = [], []
    for target in args.targets:
        host, _, port = target.rpartition(":") if ":" in target else (target, "", "22")
        target = f"{host}:{port}"
        try:
            data = kexinit(host, int(port), args.timeout)
        except socket.timeout:
            report.append({"target": target, "status": "injoignable",
                           "error": "délai dépassé : pas de réponse SSH (port filtré, ou autre service)"})
            continue
        except (OSError, ValueError) as exc:
            report.append({"target": target, "status": "injoignable", "error": str(exc)})
            continue
        found = findings_for(target, data, args.exposure)
        findings.extend(found)
        kex = [f for f in found if f["usage"] == "key-exchange"]
        pq = [f["param"] for f in kex if f["family"] in ("HYBRID-KEM", "ML-KEM")]
        host_keys = [f for f in found if f["usage"] == "signature"]
        pq_keys = [f for f in host_keys if f["family"] not in pqclib.CLASSICAL and f["family"] != "UNKNOWN"]
        sha1 = sorted({f["detail"].split(" :")[0] for f in found if f["family"] == "HASH" and f["param"] == "SHA-1"})
        report.append({
            "target": target, "status": "ok", "banner": data["banner"],
            "kex": data["kex_algorithms"], "host_keys": data["server_host_key_algorithms"],
            "chiffrements": data["cipher_s2c"], "macs": data["mac_s2c"],
            "kex_post_quantique": pq,
            "kex_classiques_encore_acceptés": [f["detail"].split()[3] for f in kex
                                              if f["family"] not in ("HYBRID-KEM", "ML-KEM")],
            "verdict": ("post-quantique proposé, mais un client peut encore négocier du classique"
                        if pq and len(pq) < len(kex) else "post-quantique seul" if pq
                        else "aucun échange de clés post-quantique"),
            "authentification": ("clés d'hôte post-quantiques seules" if pq_keys and len(pq_keys) == len(host_keys)
                                 else "clés d'hôte post-quantiques et classiques" if pq_keys
                                 else "classique : aucune clé d'hôte post-quantique"),
            "encore_fondé_sur_sha1": sha1,
        })
    pqclib.write_json(pqclib.to_cbom(findings, tool="crypto-audit-host/probe_ssh", target=",".join(args.targets)), args.out)
    print(json.dumps({"cbom": args.out, "hôtes": report}, indent=2, ensure_ascii=False))
    return 0 if all(r["status"] == "ok" for r in report) else 2


if __name__ == "__main__":
    sys.exit(main())
