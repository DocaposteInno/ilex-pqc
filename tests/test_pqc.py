"""Tests des scripts du plugin pqc. Lancer : python -m unittest discover -s tests"""

import importlib.util
import json
import os
import socket
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILLS = os.path.join(ROOT, "plugins", "pqc", "skills")
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def load(skill, name):
    path = os.path.join(SKILLS, skill, "scripts", name + ".py")
    sys.path.insert(0, os.path.dirname(path))
    spec = importlib.util.spec_from_file_location(f"{skill}.{name}".replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.path.pop(0)
    return module


def run(skill, script, *args):
    path = os.path.join(SKILLS, skill, "scripts", script)
    proc = subprocess.run([sys.executable, path, *args], capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


pqclib = load("crypto-risk-report", "pqclib")


def names(cbom_path):
    """Noms d'actifs des constats d'un CBOM (les composants de liaison sont exclus)."""
    with open(cbom_path, encoding="utf-8") as fh:
        return pqclib.asset_names(json.load(fh))


class SharedCopies(unittest.TestCase):
    def test_copies_are_identical(self):
        def read(skill, name):
            with open(os.path.join(SKILLS, skill, "scripts", name), "rb") as fh:
                return fh.read()
        ref = read("crypto-risk-report", "pqclib.py")
        for skill in ("crypto-inventory-code", "crypto-audit-host", "crypto-inventory-pki"):
            self.assertEqual(read(skill, "pqclib.py"), ref, skill)
        self.assertEqual(read("crypto-inventory-code", "rules_config.py"),
                         read("crypto-audit-host", "rules_config.py"))


class Classify(unittest.TestCase):
    CASES = {
        "X25519MLKEM768": ("HYBRID-KEM", None), "mlkem768x25519-sha256": ("HYBRID-KEM", None),
        "sntrup761x25519-sha512@openssh.com": ("HYBRID-KEM", None),
        "curve25519-sha256": ("ECDH", 255), "ecdh-sha2-nistp256": ("ECDH", 256),
        "diffie-hellman-group14-sha256": ("DH", 2048), "ssh-ed25519": ("EdDSA", 255),
        "ecdsa-sha2-nistp384": ("ECDSA", 384), "ES256": ("ECDSA", 256), "RS256": ("RSA", None),
        "prime256v1": ("EC", 256), "ffdhe3072": ("DH", 3072), "ML-DSA-65": ("ML-DSA", None),
        "SHA256withRSA": ("RSA", None), "SHA256withECDSA": ("ECDSA", None),
        "Dilithium3": ("PQ-PRESTANDARD", None), "ssh-dss": ("DSA", None),
        "HashML-DSA-65": ("HASH-ML-DSA", None), "hawk": ("PQ-WITHDRAWN", None),
    }

    def test_known_names(self):
        for token, (family, bits) in self.CASES.items():
            asset = pqclib.classify(token)
            self.assertIsNotNone(asset, token)
            self.assertEqual((asset["family"], asset["bits"]), (family, bits), token)

    def test_symmetric_and_hash_names(self):
        cases = {"AES/GCM/NoPadding": ("SYM", "AES", None), "aes-128-cbc": ("SYM", "AES-128", 128),
                 "TLS_AES_256_GCM_SHA384": ("SYM", "AES-256", 256), "DESede": ("SYM", "3DES", 112),
                 "arcfour": ("SYM", "RC4", 128), "HmacSHA384": ("HASH", "SHA-384", 384),
                 "hmac-sha2-256-etm@openssh.com": ("HASH", "SHA-256", 256), "SHA-1": ("HASH", "SHA-1", 160),
                 "md5": ("HASH", "MD5", 128), "HS256": ("HASH", "SHA-256", 256)}
        for token, expected in cases.items():
            asset = pqclib.classify(token)
            self.assertEqual((asset["family"], asset["param"], asset["bits"]), expected, token)

    def test_asymmetric_wins_over_its_hash(self):
        self.assertEqual(pqclib.classify("ecdsa-sha2-nistp256")["family"], "ECDSA")
        self.assertEqual(pqclib.classify("SHA256withRSA")["family"], "RSA")

    def test_non_algorithms(self):
        for token in ("", "describe", "modest", "umac-64@openssh.com", "default"):
            self.assertIsNone(pqclib.classify(token), token)


class Certificates(unittest.TestCase):
    def cert(self, name):
        with open(os.path.join(FIXTURES, name), "rb") as fh:
            _, der, _ = next(pqclib.pem_blocks(fh.read()))
        return pqclib.parse_certificate(der)

    def test_rsa(self):
        info = self.cert("rsa2048.pem")
        self.assertEqual((info["key"]["family"], info["key"]["bits"]), ("RSA", 2048))
        self.assertEqual(info["signature"]["hash"], "SHA-256")
        self.assertTrue(info["self_signed"])

    def test_curves(self):
        self.assertEqual(self.cert("p256.pem")["key"]["param"], "P-256")
        self.assertIn("timeStamping", self.cert("p256.pem")["eku"])
        self.assertEqual(self.cert("ed25519.pem")["key"]["family"], "EdDSA")

    def test_post_quantum(self):
        self.assertEqual((self.cert("mldsa65.pem")["key"]["family"], self.cert("mldsa65.pem")["key"]["param"]),
                         ("ML-DSA", "65"))
        slh = self.cert("slh.pem")
        self.assertEqual(slh["key"]["family"], "SLH-DSA")
        self.assertTrue(slh["ca"])

    def test_garbage_is_rejected(self):
        with self.assertRaises(pqclib.DerError):
            pqclib.parse_certificate(b"\x30\x03\x02\x01\x01")


class ScanCode(unittest.TestCase):
    FILES = {
        "src/Signer.java": 'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\nkpg.initialize(2048);\n'
                           'Signature s = Signature.getInstance("FooBar");\nKeyGenerator k = KeyGenerator.getInstance("AES");\n',
        "src/app.py": 'k = rsa.generate_private_key(public_exponent=65537,\n    key_size=3072)\n'
                      'k2 = ec.generate_private_key(ec.SECP384R1())\ntoken = jwt.encode(p, k, algorithm="ES256")\n',
        "src/main.go": "cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}\n",
        "src/a.ts": "const k = generateKeyPairSync('rsa', { modulusLength: 4096 });\n"
                    'const e = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, []);\n',
        "deploy/nginx.conf": "server { ssl_protocols TLSv1.2; ssl_ecdh_curve X25519:prime256v1; }\n# ssl_ecdh_curve sect571r1;\n",
        "deploy/sshd_config": "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n",
        "src/Sym.java": 'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\nKeyGenerator g = KeyGenerator.getInstance("AES");\ng.init(128);\n'
                        'MessageDigest d = MessageDigest.getInstance("SHA-1");\nMac m = Mac.getInstance("HmacSHA384");\n',
        "src/sym.py": "h = hashlib.md5(x)\nk = AESGCM.generate_key(bit_length=256)\n",
        "deploy/hostapd.conf": "wpa_key_mgmt=SAE WPA-EAP\nsae_groups=20\nrsn_pairwise=TKIP\n",
        "tests/test_x.py": "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n",
        "vendor/lib/v.py": "k = rsa.generate_private_key(public_exponent=65537, key_size=512)\n",
    }

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        for rel, text in self.FILES.items():
            path = os.path.join(self.tmp.name, "repo", rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
        self.out = os.path.join(self.tmp.name, "code.cbom.json")
        code, stdout, stderr = run("crypto-inventory-code", "scan_code.py", os.path.join(self.tmp.name, "repo"), "--out", self.out)
        self.assertEqual(code, 0, stderr)
        self.summary = json.loads(stdout)

    def tearDown(self):
        self.tmp.cleanup()

    def test_sizes_and_curves_are_found(self):
        found = self.summary["par_famille"]
        for name in ("RSA-2048", "RSA-3072", "RSA-4096", "EC-P-384", "ECDSA-P-256", "HYBRID-KEM-X25519MLKEM768",
                     "ECDH-Curve25519", "DH-group14", "EC-P-256"):
            self.assertIn(name, found)

    def test_unknown_is_reported_not_dropped(self):
        self.assertIn("UNKNOWN-FooBar", self.summary["par_famille"])

    def test_comments_and_vendored_are_ignored(self):
        self.assertFalse(any("sect571" in n or "512" in n for n in self.summary["par_famille"]))
        self.assertEqual(self.summary["fichiers_tiers_ignorés"], 1)

    def test_symmetric_hash_and_wifi(self):
        found = self.summary["par_famille"]
        for name in ("AES", "AES-128", "AES-256", "SHA-1", "SHA-384", "MD5", "RC4", "ECDH-P-384"):
            self.assertIn(name, found)
        self.assertTrue(any("EAP" in h["hint"] for h in self.summary["indices"]))

    def test_asymmetric_only(self):
        code, stdout, _ = run("crypto-inventory-code", "scan_code.py", os.path.join(self.tmp.name, "repo"),
                              "--out", self.out, "--asymmetric-only")
        self.assertEqual(code, 0)
        found = json.loads(stdout)["par_famille"]
        self.assertNotIn("MD5", found)
        self.assertIn("RSA-2048", found)

    def test_tests_are_marked(self):
        self.assertEqual(self.summary["par_contexte"].get("test"), 1)

    def test_tls12_hint(self):
        self.assertTrue(any("TLS 1.3" in h["hint"] for h in self.summary["indices"]))

    def test_cbom_shape(self):
        with open(self.out, encoding="utf-8") as fh:
            bom = json.load(fh)
        self.assertEqual((bom["bomFormat"], bom["specVersion"]), ("CycloneDX", "1.7"))
        self.assertTrue(all(c["type"] == "cryptographic-asset" for c in bom["components"]))


class ScanPki(unittest.TestCase):
    def test_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "pki.cbom.json")
            code, stdout, stderr = run("crypto-inventory-pki", "scan_pki.py", FIXTURES, "--out", out)
            self.assertEqual(code, 0, stderr)
            summary = json.loads(stdout)
            self.assertEqual((summary["certificats_distincts"], summary["exemplaires_de_certificats"]), (7, 7))
            for name in ("RSA-2048", "EC-P-256", "EC-P-384", "EdDSA-Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-128s", "RSA-4096", "RSA-3072"):
                self.assertIn(name, summary["par_famille"])

    def test_private_key_value_never_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = os.path.join(tmp, "k.pem")
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
            with open(key, encoding="ascii") as fh:
                secret = "".join(fh.read().splitlines()[1:-1])
            out = os.path.join(tmp, "o.json")
            code, stdout, _ = run("crypto-inventory-pki", "scan_pki.py", tmp, "--out", out)
            self.assertEqual(code, 0)
            with open(out, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("EdDSA-Ed25519", text)
            self.assertNotIn(secret[60:120], text + stdout)

    def test_pkcs11_listing_pairs_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "hsm.cbom.json")
            code, stdout, stderr = run("crypto-inventory-pki", "scan_pki.py", "--pkcs11-listing",
                                       os.path.join(FIXTURES, "pkcs11-softhsm.txt"), "--out", out)
            self.assertEqual(code, 0, stderr)
            self.assertEqual(json.loads(stdout)["par_famille"], {"RSA-2048": 1, "EC-P-256": 1})


class ScanPcap(unittest.TestCase):
    """Capture réelle : nginx 1.29 et OpenSSH 10, six sessions TLS et deux sessions SSH."""

    def test_sessions(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "trafic.cbom.json")
            code, stdout, stderr = run("crypto-audit-host", "scan_pcap.py", os.path.join(SKILLS, "crypto-audit-host", "assets", "exemple.pcap"), "--out", out)
            self.assertEqual(code, 0, stderr)
            summary = json.loads(stdout)
            self.assertEqual((summary["sessions_lues"], summary["sessions_sans_post_quantique"]), (8, 5))
            seen = {(r["serveur"], r["protocole"], r["échange_de_clés"]) for r in summary["par_serveur"]}
            for row in (("127.0.0.1:8441", "TLS 1.3", "X25519MLKEM768"), ("127.0.0.1:8441", "TLS 1.3", "secp384r1"),
                        ("127.0.0.1:8442", "TLS 1.2", "X25519"), ("127.0.0.1:22", "SSH 2", "mlkem768x25519-sha256"),
                        ("127.0.0.1:2222", "SSH 2", "curve25519-sha256")):
                self.assertIn(row, seen)
            self.assertEqual(summary["clients_sans_post_quantique"], {"127.0.0.1": 5})
            found = names(out)
            self.assertIn("HYBRID-KEM-X25519MLKEM768", found)
            self.assertIn("RSA-2048", found)  # certificat lu en clair dans la session TLS 1.2
            self.assertIn("AES-128", found)

    def test_not_a_pcap(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "x.pcap")
            with open(bad, "wb") as fh:
                fh.write(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
            code, stdout, _ = run("crypto-audit-host", "scan_pcap.py", bad, "--out", os.path.join(tmp, "o.json"))
            self.assertEqual(code, 3)
            self.assertIn("pcapng", json.loads(stdout)["erreur"])


class SamlMetadata(unittest.TestCase):
    def test_embedded_certificate(self):
        with open(os.path.join(FIXTURES, "p256.pem"), encoding="ascii") as fh:
            body = "".join(fh.read().splitlines()[1:-1])
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "idp-metadata.xml"), "w", encoding="utf-8") as fh:
                fh.write(f"<md:EntityDescriptor><ds:X509Certificate>\n{body}\n</ds:X509Certificate></md:EntityDescriptor>")
            out = os.path.join(tmp, "o.json")
            code, stdout, stderr = run("crypto-inventory-pki", "scan_pki.py", tmp, "--out", out)
            self.assertEqual(code, 0, stderr)
            self.assertEqual(json.loads(stdout)["par_famille"], {"EC-P-256": 1})


class ProbeSsh(unittest.TestCase):
    def test_reads_kexinit(self):
        def name_list(text):
            raw = text.encode()
            return struct.pack(">I", len(raw)) + raw
        lists = ["mlkem768x25519-sha256,curve25519-sha256,kex-strict-s-v00@openssh.com", "ssh-ed25519,rsa-sha2-512",
                 "x", "aes128-ctr,aes256-gcm@openssh.com", "x", "hmac-sha1"] + ["x"] * 4
        payload = b"\x14" + b"\x00" * 16 + b"".join(name_list(x) for x in lists) + b"\x00" * 5
        packet = struct.pack(">IB", len(payload) + 5, 4) + payload + b"\x00" * 4
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)

        def serve():
            conn, _ = server.accept()
            conn.sendall(b"SSH-2.0-fake\r\n" + packet)
            conn.recv(64)
            conn.close()
        threading.Thread(target=serve, daemon=True).start()
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "ssh.cbom.json")
            code, stdout, stderr = run("crypto-audit-host", "probe_ssh.py", f"127.0.0.1:{server.getsockname()[1]}", "--out", out)
            server.close()
            self.assertEqual(code, 0, stderr)
            host = json.loads(stdout)["hôtes"][0]
            self.assertEqual(host["kex_post_quantique"], ["mlkem768x25519-sha256"])
            self.assertIn("classique", host["verdict"])
            self.assertIn("ECDH-Curve25519", names(out))
            for name in ("AES-128", "AES-256", "SHA-1"):
                self.assertIn(name, names(out))

    def test_unreachable_host_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, stdout, _ = run("crypto-audit-host", "probe_ssh.py", "127.0.0.1:1", "--out", os.path.join(tmp, "o.json"), "--timeout", "2")
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(stdout)["hôtes"][0]["status"], "injoignable")


class ProbeTls(unittest.TestCase):
    def test_group_names(self):
        probe = load("crypto-audit-host", "probe_tls")
        self.assertEqual(probe.group_name("ECDH, prime256v1, 256 bits"), "prime256v1")
        self.assertEqual(probe.group_name("DH, 2048 bits"), "ffdhe2048")
        self.assertEqual(probe.group_name("X25519MLKEM768"), "X25519MLKEM768")
        self.assertTrue(probe.same_group("P-256", "prime256v1"))
        self.assertFalse(probe.same_group("X25519MLKEM768", "X25519"))
        self.assertFalse(probe.same_group("X25519", None))

    def test_missing_openssl_is_an_error_not_a_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, stdout, _ = run("crypto-audit-host", "probe_tls.py", "127.0.0.1:1", "--openssl", "openssl-absent",
                                  "--out", os.path.join(tmp, "o.json"))
            self.assertEqual(code, 3)
            self.assertIn("erreur", json.loads(stdout))


class Assess(unittest.TestCase):
    def assess(self, findings, profiles):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "in.cbom.json")
            pqclib.write_json(pqclib.to_cbom(findings, tool="test", target="t"), src)
            code, _, stderr = run("crypto-risk-report", "assess.py", src, "--out-dir", os.path.join(tmp, "r"), "--profiles", profiles)
            self.assertEqual(code, 0, stderr)
            with open(os.path.join(tmp, "r", "rapport.json"), encoding="utf-8") as fh:
                report = json.load(fh)
            with open(os.path.join(tmp, "r", "rapport.md"), encoding="utf-8") as fh:
                self.assertIn("## Priorités", fh.read())
            return {(a["family"], a.get("param"), a["usage"]): a for a in report["assets"]}

    def finding(self, token, usage=None, **extra):
        return pqclib.finding(pqclib.classify(token), source="test", location="x", usage=usage, **extra)

    def test_levels(self):
        cert = {"not_after": "2030-01-01", "ca": False, "eku": [], "self_signed": False, "sha256": "a"}
        assets = self.assess([
            self.finding("X25519MLKEM768"), self.finding("curve25519-sha256"), self.finding("ES256"),
            self.finding("rsa1024", "signature"), self.finding("ML-DSA-65"), self.finding("ML-DSA-87"),
            self.finding("ed448"),
            pqclib.finding(pqclib._asset("RSA", "2048", 2048), source="pki", location="c", usage="certificate",
                           kind="certificate", extra=cert),
            pqclib.finding(pqclib._asset("UNKNOWN", "Mystery"), source="test", location="x"),
            pqclib.finding(pqclib._asset("RSA", "3072", 3072), source="test", location="x", usage="signature"),
        ], "socle,alerte-2026-12,quantique,eidas")
        level = {k: v["level"] for k, v in assets.items()}
        # Hybride sur ML-KEM-768 : protège du quantique, mais sous la cible ML-KEM-1024 de l'avis.
        self.assertEqual(level[("HYBRID-KEM", "X25519MLKEM768", "key-exchange")], "low")
        self.assertEqual(level[("ECDH", "Curve25519", "key-exchange")], "high")
        self.assertEqual(level[("ECDSA", "P-256", "signature")], "high")
        self.assertEqual(level[("RSA", "1024", "signature")], "critical")
        # L'avis NSA vise ML-DSA-87 : le niveau 65 est conforme au quantique mais sous la cible.
        self.assertEqual(level[("ML-DSA", "65", "signature")], "low")
        self.assertEqual(level[("ML-DSA", "87", "signature")], "ok")
        # EdDSA est nommé par l'avis quelle que soit la courbe.
        self.assertEqual(level[("EdDSA", "Ed448", "signature")], "high")
        self.assertEqual(level[("UNKNOWN", "Mystery", "unknown")], "unknown")
        self.assertEqual(level[("RSA", "3072", "signature")], "medium")
        cert_hits = [h["rule"] for h in assets[("RSA", "2048", "certificate")]["hits"]]
        self.assertIn("eidas-rsa-validite", cert_hits)

    def test_symmetric_levels(self):
        assets = self.assess([self.finding("aes-128-gcm"), self.finding("aes-256-gcm"), self.finding("3des-cbc"),
                              self.finding("sha1"), self.finding("sha384"), self.finding("sha256")],
                             "socle,alerte-2026-12,quantique")
        level = {a["param"]: a["level"] for a in assets.values()}
        self.assertEqual(level, {"AES-128": "low", "AES-256": "ok", "3DES": "high", "SHA-1": "medium",
                                 "SHA-384": "ok", "SHA-256": "low"})

    def test_registry(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, reg = os.path.join(tmp, "in.cbom.json"), os.path.join(tmp, "registre.json")
            findings = [pqclib.finding(pqclib.classify("curve25519-sha256"), source="ssh", location="bastion:22"),
                        pqclib.finding(pqclib.classify("ES256"), source="code", location="src/a.py", line=3)]
            pqclib.write_json(pqclib.to_cbom(findings, tool="t", target="t"), src)
            with open(reg, "w", encoding="utf-8") as fh:
                json.dump({"systems": [{"name": "Bastion", "match": ["bastion:22"], "product": "OpenSSH 10.0",
                                        "owner": "Exploitation", "criticality": "haute"},
                                       {"name": "Inconnu", "match": ["nulle-part"], "criticality": ""}]}, fh)
            code, _, stderr = run("crypto-risk-report", "assess.py", src, "--registry", reg, "--out-dir", os.path.join(tmp, "r"))
            self.assertEqual(code, 0, stderr)
            with open(os.path.join(tmp, "r", "rapport.json"), encoding="utf-8") as fh:
                report = json.load(fh)
            self.assertEqual(report["systems"][0]["todo"], 1)
            self.assertEqual(report["systems"][0]["algorithms"], ["ECDH-Curve25519"])
            self.assertEqual((report["unattached"], report["unattached_examples"]), (1, ["src/a.py"]))
            first = report["assets"][0]
            self.assertEqual(first["systems"], ["Bastion"])  # la criticité fait passer ce système en tête
            with open(os.path.join(tmp, "r", "rapport.md"), encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("## Fiches par système", text)
            self.assertIn("| Bastion | OpenSSH 10.0 | Exploitation | haute |", text)
            self.assertIn("| Inconnu | à relever | à désigner | à relever |", text)
            bad = os.path.join(tmp, "bad.json")
            with open(bad, "w", encoding="utf-8") as fh:
                json.dump({"systems": [{"name": "X", "match": ["x"], "criticality": "énorme"}]}, fh)
            code, _, stderr = run("crypto-risk-report", "assess.py", src, "--registry", bad, "--out-dir", os.path.join(tmp, "r2"))
            self.assertNotEqual(code, 0)
            self.assertIn("criticité inconnue", stderr)

    def test_eidas_rule_only_with_profile(self):
        cert = {"not_after": "2030-01-01", "sha256": "a"}
        f = pqclib.finding(pqclib._asset("RSA", "2048", 2048), source="pki", location="c", usage="certificate",
                           kind="certificate", extra=cert)
        hits = [h["rule"] for h in self.assess([f], "socle,quantique")[("RSA", "2048", "certificate")]["hits"]]
        self.assertFalse(any(r.startswith("eidas") for r in hits))

    def test_severity_table_is_well_formed(self):
        with open(os.path.join(SKILLS, "crypto-risk-report", "data", "severity.json"), encoding="utf-8") as fh:
            table = json.load(fh)
        ids = []
        for profile in table["profiles"].values():
            self.assertTrue(profile["sources"])
            for rule in profile["rules"]:
                self.assertIn(rule["level"], table["levels"])
                for field in ("id", "match", "why", "action", "normative"):
                    self.assertIn(field, rule)
                ids.append(rule["id"])
        self.assertEqual(len(ids), len(set(ids)))

    def test_foreign_cbom(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "ext.cbom.json")
            with open(src, "w", encoding="utf-8") as fh:
                json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
                    {"type": "cryptographic-asset", "name": "RSA-2048", "cryptoProperties": {
                        "assetType": "algorithm", "algorithmProperties": {"primitive": "signature", "parameterSetIdentifier": "2048"}}},
                    {"type": "cryptographic-asset", "name": "AES-256-GCM", "cryptoProperties": {"assetType": "algorithm"}},
                ]}, fh)
            code, stdout, stderr = run("crypto-risk-report", "assess.py", src, "--out-dir", os.path.join(tmp, "r"))
            self.assertEqual(code, 0, stderr)
            summary = json.loads(stdout)
            self.assertEqual((summary["actifs"], summary["ignorés_hors_périmètre"]), (2, 0))


class Compare(unittest.TestCase):
    def test_before_after(self):
        def report(assets):
            return {"assets": [{"family": f, "param": p, "usage": "key-exchange", "source": "tls", "level": lvl,
                                "hits": [{"rule": "r"}], "occurrences": [{"location": "srv:443"}]} for f, p, lvl in assets]}
        with tempfile.TemporaryDirectory() as tmp:
            before, after = os.path.join(tmp, "b.json"), os.path.join(tmp, "a.json")
            with open(before, "w", encoding="utf-8") as fh:
                json.dump(report([("ECDH", "Curve25519", "high"), ("DH", "2048", "high")]), fh)
            with open(after, "w", encoding="utf-8") as fh:
                json.dump(report([("ECDH", "Curve25519", "high"), ("HYBRID-KEM", "X25519MLKEM768", "ok")]), fh)
            code, stdout, _ = run("crypto-remediate", "compare.py", before, after)
            result = json.loads(stdout)
            self.assertEqual(code, 0)
            self.assertEqual(result["bilan"]["corrigé"], 1)
            self.assertEqual(result["bilan"]["inchangé"], 1)
            self.assertEqual(result["protection ajoutée"][0]["actif"], "HYBRID-KEM-X25519MLKEM768")


def _pcap(path, flows):
    """Écrit un pcap IPv4 brut : flows = [(source, port, destination, port, octets)]."""
    def ip(addr):
        return bytes(int(x) for x in addr.split("."))
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for src, sport, dst, dport, data in flows:
            tcp = struct.pack(">HHIIBBHHH", sport, dport, 1000, 0, 5 << 4, 0x18, 65535, 0, 0) + data
            packet = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0) + ip(src) + ip(dst) + tcp
            fh.write(struct.pack("<IIII", 0, 0, len(packet), len(packet)) + packet)


def _record(kind, body):
    return struct.pack(">BHH", kind, 0x0303, len(body)) + body


def _server_hello(group, retry=False):
    random = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c") if retry else b"\x11" * 32
    ext = struct.pack(">HHH", 43, 2, 0x0304) + struct.pack(">HHH", 51, 2, group)
    body = b"\x03\x03" + random + b"\x00" + b"\x13\x02" + b"\x00" + struct.pack(">H", len(ext)) + ext
    return _record(22, b"\x02" + len(body).to_bytes(3, "big") + body)


class Recette011(unittest.TestCase):
    """Défauts relevés par la recette de la version 0.1.0."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, text):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_pcap_reads_session_after_hello_retry(self):
        hello = _record(22, b"\x01\x00\x00\x02\x03\x03")
        retried = _server_hello(29, retry=True) + _record(20, b"\x01") + _server_hello(29) + _record(23, b"\x00" * 30)
        direct = _server_hello(4588) + _record(20, b"\x01") + _record(23, b"\x00" * 30)
        truncated = _server_hello(29, retry=True) + _record(20, b"\x01")
        capture = os.path.join(self.tmp, "c.pcap")
        _pcap(capture, [("192.0.2.31", 50001, "192.0.2.1", 443, hello), ("192.0.2.1", 443, "192.0.2.31", 50001, retried),
                        ("192.0.2.32", 50002, "192.0.2.1", 443, hello), ("192.0.2.1", 443, "192.0.2.32", 50002, direct),
                        ("192.0.2.33", 50003, "192.0.2.1", 443, hello), ("192.0.2.1", 443, "192.0.2.33", 50003, truncated)])
        code, stdout, stderr = run("crypto-audit-host", "scan_pcap.py", capture, "--out", os.path.join(self.tmp, "o.json"))
        self.assertEqual(code, 0, stderr)
        summary = json.loads(stdout)
        self.assertEqual((summary["sessions_lues"], summary["sessions_sans_post_quantique"]), (2, 1))
        self.assertEqual(summary["clients_sans_post_quantique"], {"192.0.2.31": 1})
        self.assertEqual(summary["sessions_avec_nouvelle_tentative"], {"192.0.2.1:443": 1})
        self.assertEqual(summary["sessions_non_lues"], 1)

    def test_code_scan_reports_key_files(self):
        self.write("repo/conf/leaked.key", "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n")
        self.write("repo/conf/store.p12", "binaire")
        self.write("repo/src/c.py", "c = Cipher(algorithms.AES(k), modes.ECB())\n")
        self.write("repo/src/C.java", 'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n')
        self.write("repo/src/jwt.js", "const refused = ['RS256', 'none'];\njwt.sign(p, k, { algorithm: 'HS256' });\n"
                                      "verify(t, k, { algorithms: ['ES384'] });\n")
        code, stdout, stderr = run("crypto-inventory-code", "scan_code.py", os.path.join(self.tmp, "repo"),
                                   "--out", os.path.join(self.tmp, "o.json"))
        self.assertEqual(code, 0, stderr)
        summary = json.loads(stdout)
        self.assertEqual(summary["fichiers_de_clés_et_certificats"]["exemples"], ["conf/leaked.key", "conf/store.p12"])
        hints = {(h["location"], h["hint"].split(" :")[0]) for h in summary["indices"]}
        self.assertIn(("conf/leaked.key", "Clé privée dans le dépôt"), hints)
        self.assertTrue(any(h["location"] == "src/jwt.js" and "liste de refus" in h["hint"] for h in summary["indices"]))
        found = names(os.path.join(self.tmp, "o.json"))
        for name in ("ECB", "AES-ECB", "SHA-256", "ECDSA-P-384"):  # mode ECB, JWT HMAC, JWT hors liste de refus
            self.assertIn(name, found)
        with open(os.path.join(self.tmp, "o.json"), encoding="utf-8") as fh:
            places = [(o["location"], o.get("line")) for c in json.load(fh)["components"]
                      for o in c.get("evidence", {}).get("occurrences", [])]
        self.assertNotIn(("src/jwt.js", 1), places)  # RS256 n'est cité que dans la liste de refus
        code, stdout, stderr = run("crypto-inventory-code", "scan_code.py", os.path.join(self.tmp, "repo", "src", "c.py"),
                                   "--out", os.path.join(self.tmp, "o2.json"))
        self.assertEqual((code, json.loads(stdout)["fichiers_lus"]), (0, 1), stderr)

    def test_config_removals_and_openssl_groups(self):
        self.write("etc/sshd_config", "KexAlgorithms -curve25519-sha256,ecdh-sha2-nistp384\n"
                                      "HostKeyAlgorithms +ssh-rsa\nCiphers ^aes256-gcm@openssh.com\n")
        self.write("etc/nginx.conf", "server {\n  ssl_conf_command Groups *X25519MLKEM768/X25519:-secp521r1;\n"
                                     "  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:!3DES:HIGH;\n}\n")
        self.write("etc/swanctl.conf", "proposals = aes128-sha256-x25519\n")
        out = os.path.join(self.tmp, "o.json")
        code, stdout, stderr = run("crypto-audit-host", "scan_configs.py", os.path.join(self.tmp, "etc"), "--out", out)
        self.assertEqual(code, 0, stderr)
        summary = json.loads(stdout)
        found = names(out)
        self.assertNotIn("ECDH-P-384", found)   # retiré par le préfixe « - »
        self.assertNotIn("ECDH-P-521", found)   # retiré de la liste OpenSSL
        self.assertNotIn("3DES", found)
        self.assertIn("Directive de retrait", " ".join(h["hint"] for h in summary["indices"]))
        self.assertEqual(found.count("ECDH-Curve25519"), 1)
        for name in ("HYBRID-KEM-X25519MLKEM768", "RSA", "AES-256", "AES-128"):
            self.assertIn(name, found)
        with open(out, encoding="utf-8") as fh:
            where = {c["name"]: [o["location"].rsplit("/", 1)[1] for o in c["evidence"]["occurrences"]]
                     for c in json.load(fh)["components"]}
        self.assertEqual(where["ECDH-Curve25519"], ["nginx.conf", "swanctl.conf"])
        self.assertEqual(where["AES-128"], ["nginx.conf", "swanctl.conf"])

    def assess(self, findings, *args):
        src = os.path.join(self.tmp, "in.cbom.json")
        pqclib.write_json(pqclib.to_cbom(findings, tool="t", target="t"), src)
        out = os.path.join(self.tmp, "r")
        code, stdout, stderr = run("crypto-risk-report", "assess.py", src, "--out-dir", out, *args)
        self.assertEqual(code, 0, stderr)
        with open(os.path.join(out, "rapport.json"), encoding="utf-8") as fh:
            report = json.load(fh)
        with open(os.path.join(out, "rapport.md"), encoding="utf-8") as fh:
            return report, fh.read()

    def test_registry_matches_whole_words(self):
        kex = pqclib.classify("curve25519-sha256")
        reg = self.write("reg.json", json.dumps({"systems": [{"name": "SSH22", "match": ["127.0.0.1:22"]}]}))
        report, _ = self.assess([pqclib.finding(kex, source="ssh", location="127.0.0.1:2222"),
                                 pqclib.finding(kex, source="ssh", location="127.0.0.1:22")], "--registry", reg)
        systems = {o["location"]: o["system"] for a in report["assets"] for o in a["occurrences"]}
        self.assertEqual(systems, {"127.0.0.1:2222": None, "127.0.0.1:22": "SSH22"})

    def test_expired_certificate_and_overlapping_roots(self):
        cert = {"not_after": "2020-01-02", "subject": "CN=vieux", "ca": False, "eku": [], "self_signed": True, "sha256": "a"}
        kex = pqclib.classify("prime256v1")
        other = os.path.join(self.tmp, "racine.cbom.json")  # le même dépôt, inventorié depuis une autre racine
        pqclib.write_json(pqclib.to_cbom([
            pqclib.finding(kex, source="config", location="banc/depot/conf/nginx.conf", line=7, usage="key-exchange")],
            tool="t", target="t"), other)
        src = os.path.join(self.tmp, "in.cbom.json")
        pqclib.write_json(pqclib.to_cbom([
            pqclib.finding(pqclib._asset("RSA", "2048", 2048), source="pki", location="c.pem", usage="certificate",
                           kind="certificate", extra=cert),
            pqclib.finding(kex, source="config", location="conf/nginx.conf", line=7, usage="key-exchange"),
            pqclib.finding(kex, source="config", location="autre/nginx.conf", line=7, usage="key-exchange")],
            tool="t", target="t"), src)
        out = os.path.join(self.tmp, "r")
        code, _, stderr = run("crypto-risk-report", "assess.py", src, other, "--out-dir", out)
        self.assertEqual(code, 0, stderr)
        with open(os.path.join(out, "rapport.json"), encoding="utf-8") as fh:
            report = json.load(fh)
        with open(os.path.join(out, "rapport.md"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertEqual(report["expired_certificates"], 1)
        self.assertIn("## Certificats échus", text)
        self.assertIn("ÉCHU depuis le 2020-01-02", text)
        places = [o["location"] for a in report["assets"] if a.get("param") == "P-256" for o in a["occurrences"]]
        self.assertEqual(sorted(places), ["autre/nginx.conf", "banc/depot/conf/nginx.conf"])

    def test_assess_errors_are_messages(self):
        bad = self.write("bad.json", "{pas du json")
        for path, word in ((os.path.join(self.tmp, "absent.json"), "illisible"), (bad, "JSON valide")):
            code, _, stderr = run("crypto-risk-report", "assess.py", path, "--out-dir", os.path.join(self.tmp, "r"))
            self.assertNotEqual(code, 0)
            self.assertIn(word, stderr)
            self.assertNotIn("Traceback", stderr)
        empty = self.write("vide.json", json.dumps({"bomFormat": "CycloneDX", "components": []}))
        code, _, stderr = run("crypto-risk-report", "assess.py", empty, "--out-dir", os.path.join(self.tmp, "r"))
        self.assertEqual(code, 0)
        self.assertIn("aucun actif", stderr)

    def test_foreign_signature_keeps_its_hash(self):
        src = self.write("ext.json", json.dumps({"bomFormat": "CycloneDX", "components": [
            {"type": "cryptographic-asset", "name": "SHA1withRSA", "cryptoProperties": {"assetType": "algorithm"}}]}))
        code, _, stderr = run("crypto-risk-report", "assess.py", src, "--out-dir", os.path.join(self.tmp, "r"))
        self.assertEqual(code, 0, stderr)
        with open(os.path.join(self.tmp, "r", "rapport.json"), encoding="utf-8") as fh:
            self.assertEqual(sorted(a["family"] for a in json.load(fh)["assets"]), ["HASH", "RSA"])

    def test_compare_keeps_ports_apart(self):
        def report(levels):
            return {"assets": [{"family": "ECDH", "param": "Curve25519", "usage": "key-exchange", "source": "trafic",
                                "level": level, "hits": [{"rule": "r"}], "occurrences": [{"location": where}]}
                               for where, level in levels.items()] +
                              [{"family": "HYBRID-KEM", "param": "X25519MLKEM768", "usage": "key-exchange",
                                "source": "trafic", "level": "low", "hits": [{"rule": "r"}],
                                "occurrences": [{"location": "srv:443"}]}][:len(levels) - 1]}
        before = self.write("b.json", json.dumps(report({"srv:443": "high", "srv:4443": "high"})))
        after = self.write("a.json", json.dumps(report({"srv:4443": "high"})))
        code, stdout, _ = run("crypto-remediate", "compare.py", before, after)
        result = json.loads(stdout)
        self.assertEqual((code, result["code_de_retour"]), (0, 0))
        self.assertEqual([x["où"] for x in result["corrigé"]], ["srv:443"])
        self.assertEqual([x["où"] for x in result["inchangé"]], ["srv:4443"])


class Format(unittest.TestCase):
    """Structure CycloneDX 1.7 : clés, certificats et leurs liens."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def scan(self, target, *args):
        out = os.path.join(self.tmp, "pki.cbom.json")
        code, stdout, stderr = run("crypto-inventory-pki", "scan_pki.py", target, "--out", out, *args)
        self.assertEqual(code, 0, stderr)
        with open(out, encoding="utf-8") as fh:
            return json.loads(stdout), json.load(fh), out

    def test_certificate_links_to_key_and_signature(self):
        _, bom, _ = self.scan(os.path.join(FIXTURES, "rsa2048.pem"))
        by_ref = {c["bom-ref"]: c for c in bom["components"]}
        cert = next(c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "certificate")
        props = cert["cryptoProperties"]["certificateProperties"]
        self.assertEqual(cert["description"], "RSA-2048")
        self.assertTrue(cert["name"].startswith("CN="))
        self.assertEqual(props["fingerprint"]["alg"], "SHA-256")
        related = {r["type"]: by_ref[r["ref"]] for r in props["relatedCryptographicAssets"]}
        key = related["publicKey"]["cryptoProperties"]["relatedCryptoMaterialProperties"]
        self.assertEqual((key["type"], key["size"]), ("public-key", 2048))
        self.assertEqual(related["algorithm"]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"], "RSASSA-PKCS1")
        # Les composants de liaison ne sont pas des constats : le rapport ne compte que le certificat.
        code, stdout, stderr = run("crypto-risk-report", "assess.py", os.path.join(self.tmp, "pki.cbom.json"),
                                   "--out-dir", os.path.join(self.tmp, "r"))
        self.assertEqual((code, json.loads(stdout)["actifs"]), (0, 1), stderr)
        with open(os.path.join(self.tmp, "r", "inventaire.cbom.json"), encoding="utf-8") as fh:
            levels = [p["value"] for c in json.load(fh)["components"] for p in c["properties"] if p["name"] == "ilex:pqc:level"]
        self.assertEqual(len(levels), 1)

    def test_ed25519_public_key_derivation(self):
        # RFC 8032, section 7.1, vecteur de test 1.
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        self.assertEqual(pqclib.ed25519_public(seed).hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")

    @unittest.skipUnless(shutil.which("openssl") and shutil.which("ssh-keygen"), "openssl et ssh-keygen requis")
    def test_keys_are_identified_by_their_public_part(self):
        d = os.path.join(self.tmp, "pki")
        os.makedirs(d)

        def openssl(*args, **env):
            subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=d, env=dict(os.environ, **env))

        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "a.key", "-out", "a.crt", "-subj", "/CN=a", "-days", "30")
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "b.key", "-out", "b.crt", "-subj", "/CN=b", "-days", "30")
        openssl("req", "-x509", "-newkey", "ed25519", "-nodes", "-keyout", "e.key", "-out", "e.crt", "-subj", "/CN=e", "-days", "30")
        openssl("pkey", "-in", "a.key", "-pubout", "-out", "a.pub.pem")
        openssl("pkcs12", "-export", "-inkey", "b.key", "-in", "b.crt", "-out", "b.p12", "-passout", "env:PW", PW="secret")
        with open(os.path.join(d, "a.ssh.pub"), "wb") as fh:
            fh.write(subprocess.run(["ssh-keygen", "-y", "-f", os.path.join(d, "a.key")], check=True, capture_output=True).stdout)
        os.remove(os.path.join(d, "b.crt"))
        summary, bom, _ = self.scan(d)
        # Deux clés RSA 2048 distinctes restent deux clés ; a.key, a.pub.pem et a.ssh.pub n'en font qu'une.
        self.assertEqual((summary["clés_distinctes"], summary["exemplaires_de_clés"]), (3, 5))
        self.assertEqual(summary["certificats_dont_la_clé_privée_est_présente"], ["a.crt#1", "e.crt#1"])
        self.assertEqual(summary["clés_privées_sans_certificat"], ["b.key#1"])
        public = [c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "related-crypto-material"
                  and c["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"] == "public-key"
                  and c.get("evidence")]
        self.assertEqual(sorted(o["location"] for o in public[0]["evidence"]["occurrences"]), ["a.pub.pem#1", "a.ssh.pub#1"])
        self.assertTrue(any("--p12-password-env" in n["note"] for n in summary["non_lus"]))
        os.environ["PQC_TEST_PW"] = "secret"
        try:
            summary, _, _ = self.scan(d, "--p12-password-env", "PQC_TEST_PW")
        finally:
            del os.environ["PQC_TEST_PW"]
        self.assertEqual(summary["certificats_distincts"], 3)
        self.assertEqual(summary["clés_privées_sans_certificat"], [])

    def test_pss_signature_hash_and_expiry(self):
        summary, _, _ = self.scan(FIXTURES)
        self.assertEqual(summary["certificats_échus"], [])
        self.assertNotIn("RSA-PSS", summary["signatures_des_certificats_distincts"])


class ProbeDetails(unittest.TestCase):
    def test_ssh_sha1_is_kept(self):
        probe = load("crypto-audit-host", "probe_ssh")
        data = {"kex_algorithms": ["mlkem768x25519-sha256", "diffie-hellman-group14-sha1"],
                "server_host_key_algorithms": ["ssh-rsa", "rsa-sha2-512", "ssh-ed25519"],
                "cipher_s2c": ["aes256-gcm@openssh.com"], "mac_s2c": ["hmac-sha2-256"]}
        found = probe.findings_for("h:22", data, "internal")
        sha1 = [f["detail"] for f in found if f["family"] == "HASH" and f["param"] == "SHA-1"]
        self.assertEqual(len(sha1), 2)
        self.assertTrue(any("ssh-rsa" in d for d in sha1) and any("group14-sha1" in d for d in sha1))

    def test_tls_error_is_a_sentence(self):
        probe = load("crypto-audit-host", "probe_tls")
        raw = "40E7A5C3:error:0A00010B:SSL routines:tls_validate_record_header:wrong version number:../ssl/record.c:1\n"
        self.assertIn("ne parle pas TLS", probe.openssl_error(raw))
        self.assertEqual(probe.openssl_error("connect:errno=111\nConnection refused"), "connexion refusée (aucun service sur ce port)")
        self.assertNotIn("\n", probe.openssl_error("80:error:0A000126:SSL routines::unexpected eof while reading:x.c:1\n"))

    def test_compare_ignores_the_scan_root(self):
        def report(root):
            return {"assets": [{"family": "ECDH", "param": "P-256", "usage": "key-exchange", "source": "config", "level": "high",
                                "hits": [{"rule": "r"}], "occurrences": [{"location": f"{root}/nginx.conf", "line": 3},
                                                                         {"location": f"{root}/conf.d/a.conf", "line": 1}]}]}
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for name, root in (("b.json", "/etc/nginx"), ("a.json", "rem/copie")):
                paths.append(os.path.join(tmp, name))
                with open(paths[-1], "w", encoding="utf-8") as fh:
                    json.dump(report(root), fh)
            code, stdout, _ = run("crypto-remediate", "compare.py", *paths)
            self.assertEqual((code, json.loads(stdout)["bilan"]["inchangé"]), (0, 2))
            code, stdout, _ = run("crypto-remediate", "compare.py", *paths, "--keep-paths")
            self.assertEqual((code, json.loads(stdout)["bilan"]["apparu"]), (1, 2))
            code, _, stderr = run("crypto-remediate", "compare.py", paths[0], os.path.join(tmp, "absent.json"))
            self.assertNotEqual(code, 0)
            self.assertNotIn("Traceback", stderr)


class ContreRecette(unittest.TestCase):
    """Défauts trouvés par la contre-recette des corrections 0.1.1."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, text):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def assess(self, inventories, *args, out="r"):
        out = os.path.join(self.tmp, out)
        code, stdout, stderr = run("crypto-risk-report", "assess.py", *inventories, "--out-dir", out, *args)
        self.assertEqual(code, 0, stderr)
        with open(os.path.join(out, "rapport.json"), encoding="utf-8") as fh:
            return json.load(fh), out

    def cbom(self, name, findings):
        path = os.path.join(self.tmp, name)
        pqclib.write_json(pqclib.to_cbom(findings, tool="t", target="t"), path)
        return path

    def test_registry_path_prefix_still_matches(self):
        kex = pqclib.classify("prime256v1")
        src = self.cbom("c.cbom.json", [
            pqclib.finding(kex, source="config", location="services/portail/nginx.conf", line=2, usage="key-exchange"),
            pqclib.finding(kex, source="config", location="services/portail-admin/nginx.conf", line=2, usage="key-exchange")])
        reg = self.write("reg.json", json.dumps({"systems": [
            {"name": "Portail", "match": ["services/portail/"]}, {"name": "Admin", "match": ["services/portail-admin"]}]}))
        report, _ = self.assess([src], "--registry", reg)
        systems = {o["location"]: o["system"] for a in report["assets"] for o in a["occurrences"]}
        self.assertEqual(systems, {"services/portail/nginx.conf": "Portail", "services/portail-admin/nginx.conf": "Admin"})

    def test_merged_inventory_reads_back_identically(self):
        kex = pqclib.classify("x25519")
        key = dict(pqclib._asset("RSA", "2048", 2048), key_id="ab" * 32)
        findings = [pqclib.finding(kex, source="tls", location=f"h{i}:443", usage="key-exchange", kind="protocol",
                                   extra={"exposure": exposure}) for i, exposure in enumerate(("internal", "external"))]
        findings.append(pqclib.finding(key, source="pki", location="k.pem#1", kind="key",
                                       extra={"key_type": "private", "encrypted": True}))
        report, out = self.assess([self.cbom("a.cbom.json", findings)])
        merged = os.path.join(out, "inventaire.cbom.json")
        again, _ = self.assess([merged], out="r2")
        self.assertEqual(len(report["assets"]), 3)
        self.assertEqual(sorted((a["family"], a["level"], a.get("exposure")) for a in again["assets"]),
                         sorted((a["family"], a["level"], a.get("exposure")) for a in report["assets"]))
        with open(merged, encoding="utf-8") as fh:
            material = [c["cryptoProperties"]["relatedCryptoMaterialProperties"] for c in json.load(fh)["components"]
                        if c["cryptoProperties"]["assetType"] == "related-crypto-material"]
        self.assertEqual(material[0]["securedBy"], {"mechanism": "Software"})  # une clé chiffrée le reste

    def test_same_inventory_keeps_two_files_with_the_same_name(self):
        kex = pqclib.classify("prime256v1")
        src = self.cbom("c.cbom.json", [
            pqclib.finding(kex, source="config", location="nginx.conf", line=3, usage="key-exchange"),
            pqclib.finding(kex, source="config", location="deploy/nginx.conf", line=3, usage="key-exchange")])
        report, _ = self.assess([src])
        self.assertEqual(sorted(o["location"] for o in report["assets"][0]["occurrences"]), ["deploy/nginx.conf", "nginx.conf"])

    def test_cipher_strings_and_free_text(self):
        self.write("etc/nginx.conf", "server {\n  ssl_ciphers 'ECDHE-RSA-AES128-SHA:DES-CBC3-SHA';\n}\n")
        self.write("etc/stunnel.conf", "ciphers = ECDHE-RSA-AES256-GCM-SHA384\n")
        self.write("etc/haproxy.cfg", "  bind :443 ssl crt /x.pem ciphers RC4-SHA\n")
        self.write("etc/app.yaml", 'description: "we removed legacy ciphers RC4 and DES from the list"\nnote: allowed ciphers des\n')
        self.write("etc/ipsec.conf", "  esp=3des-md5\n  ike=aes256-sha256-modp1024\n")
        out = os.path.join(self.tmp, "o.json")
        code, _, stderr = run("crypto-audit-host", "scan_configs.py", os.path.join(self.tmp, "etc"), "--out", out)
        self.assertEqual(code, 0, stderr)
        with open(out, encoding="utf-8") as fh:
            comps = json.load(fh)["components"]
        where = {}
        for c in comps:
            props = {p["name"][9:]: p["value"] for p in c["properties"]}
            for o in c["evidence"]["occurrences"]:
                where.setdefault(os.path.basename(o["location"]), set()).add((c["name"], props["usage"]))
        self.assertEqual(where["nginx.conf"], {("AES-128", "symmetric"), ("3DES", "symmetric")})
        self.assertEqual(where["stunnel.conf"], {("AES-256", "symmetric")})
        self.assertEqual(where["haproxy.cfg"], {("RC4", "symmetric")})
        self.assertNotIn("app.yaml", where)
        self.assertEqual(where["ipsec.conf"], {("3DES", "symmetric"), ("MD5", "hash"), ("AES-256", "symmetric"),
                                               ("SHA-256", "hash"), ("DH-1024", "key-exchange")})

    def test_ecb_word_and_refusal_words_in_passing(self):
        self.write("repo/docs/rates.md", "Rates are taken from the ECB daily feed.\n")
        self.write("repo/src/R.java", "// ECB reference rate\nint x = 1;\n")
        self.write("repo/src/c.js", "const c = crypto.createCipheriv('aes-128-ecb', k, null);\n"
                                    "jwt.verify(t, pub, { algorithms: ['RS256'] }); // insecure 'none' is disallowed\n"
                                    "https.get({ rejectUnauthorized: false, alg: 'ES256' });\n"
                                    "const denied = ['PS512', 'none'];\n")
        self.write("repo/tests/helpers.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        out = os.path.join(self.tmp, "o.json")
        code, stdout, stderr = run("crypto-inventory-code", "scan_code.py", os.path.join(self.tmp, "repo"), "--out", out)
        self.assertEqual(code, 0, stderr)
        with open(out, encoding="utf-8") as fh:
            places = {(c["name"], o["location"], o.get("line")) for c in json.load(fh)["components"]
                      for o in c["evidence"]["occurrences"]}
        self.assertFalse([p for p in places if p[1] in ("docs/rates.md", "src/R.java")])
        self.assertIn(("AES-128-ECB", "src/c.js", 1), places)
        self.assertIn(("RSA", "src/c.js", 2), places)
        self.assertIn(("ECDSA-P-256", "src/c.js", 3), places)
        self.assertFalse([p for p in places if p[1:] == ("src/c.js", 4)])
        code, stdout, stderr = run("crypto-inventory-code", "scan_code.py",
                                   os.path.join(self.tmp, "repo", "tests", "helpers.py"), "--out", out)
        self.assertEqual(json.loads(stdout)["par_contexte"], {"test": 1}, stderr)

    def test_compare_root_change_is_stable(self):
        def report(files, level="high"):
            return {"assets": [{"family": "EC", "param": "P-256", "usage": "key-exchange", "source": "config", "level": level,
                                "hits": [{"rule": "r"}], "occurrences": [{"location": f, "line": 1} for f in files]}]}

        def compare(before, after, *args):
            b = self.write("b.json", json.dumps(before))
            a = self.write("a.json", json.dumps(after))
            code, stdout, stderr = run("crypto-remediate", "compare.py", b, a, *args)
            self.assertNotIn("Traceback", stderr)
            return code, json.loads(stdout)

        # Un fichier n'a plus de constat : l'autre reste « inchangé », sans changement de racine.
        code, result = compare(report(["etc/nginx/nginx.conf", "etc/ssh/sshd_config"]), report(["etc/nginx/nginx.conf"]))
        self.assertEqual((code, result["bilan"]["inchangé"], result["bilan"]["corrigé"], result["bilan"]["apparu"]), (0, 1, 1, 0))
        # Chemins absolus et relatifs mêlés : la copie de travail est rapprochée de /etc/nginx.
        code, result = compare(report(["/etc/nginx/nginx.conf", "/etc/nginx/conf.d/a.conf"]),
                               report(["copie/nginx.conf", "copie/conf.d/a.conf"]))
        self.assertEqual((code, result["bilan"]["inchangé"]), (0, 2))
        self.assertEqual(result["racines_rapprochées"], {"avant": "/etc/nginx", "après": "copie"})


if __name__ == "__main__":
    unittest.main()
