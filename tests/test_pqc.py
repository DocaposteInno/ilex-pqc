"""Tests des scripts du plugin pqc. Lancer : python -m unittest discover -s tests"""

import importlib.util
import json
import os
import socket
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


def names(cbom_path):
    with open(cbom_path, encoding="utf-8") as fh:
        return [c["name"] for c in json.load(fh)["components"]]


pqclib = load("crypto-risk-report", "pqclib")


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
            self.assertEqual(summary["certificats"], 7)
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
            code, stdout, stderr = run("crypto-audit-host", "scan_pcap.py", os.path.join(FIXTURES, "sessions.pcap"), "--out", out)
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
        self.assertEqual(level[("HYBRID-KEM", "X25519MLKEM768", "key-exchange")], "ok")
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


if __name__ == "__main__":
    unittest.main()
