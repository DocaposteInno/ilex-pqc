"""Règles de détection de la cryptographie asymétrique dans le code source.

Une règle : `id`, `re`, puis l'algorithme par `alg` (fixe) ou par le groupe nommé `alg` ;
`bits` (groupe nommé) ou `near` (expression cherchée dans les lignes voisines) donnent la
taille ou la courbe ; `map` traduit un nom propre au langage. Voir `pqclib.scan_text`.
"""

KEX, SIG, ENC, GEN = "key-exchange", "signature", "encryption", "key-generation"

# Symétrique et hachage : l'usage vient du classement (symmetric, hash).

JAVA = [
    {"id": "java-keypairgenerator", "re": r"KeyPairGenerator\.getInstance\(\s*\"(?P<alg>[^\"]+)\"", "usage": GEN,
     "near": r"\.initialize\(\s*(\d{3,5})\b|ECGenParameterSpec\(\s*\"([^\"]+)\"|NamedParameterSpec\.(\w+)", "strict": True},
    {"id": "java-signature", "re": r"Signature\.getInstance\(\s*\"(?P<alg>[^\"]+)\"", "usage": SIG, "strict": True},
    {"id": "java-keyagreement", "re": r"KeyAgreement\.getInstance\(\s*\"(?P<alg>[^\"]+)\"", "usage": KEX, "strict": True},
    {"id": "java-cipher", "re": r"Cipher\.getInstance\(\s*\"(?P<alg>[^\"]+)\"", "strict": True},
    {"id": "java-digest", "re": r"(?:MessageDigest|Mac)\.getInstance\(\s*\"(?P<alg>[^\"]+)\"", "strict": True},
    {"id": "java-keygenerator", "re": r"KeyGenerator\.getInstance\(\s*\"(?P<alg>[^\"]+)\"", "near": r"\.init\(\s*(\d{3})\b"},
    {"id": "java-keyfactory", "re": r"KeyFactory\.getInstance\(\s*\"(?P<alg>[^\"]+)\""},
    {"id": "java-kem", "re": r"\bKEM\.getInstance\(\s*\"(?P<alg>[^\"]+)\"", "usage": KEX, "strict": True},
    {"id": "java-bc-rsa", "re": r"\bRSA(?:KeyPairGenerator|Engine|DigestSigner|BlindedEngine)\b", "alg": "RSA"},
    {"id": "java-bc-ec", "re": r"\bEC(?:KeyPairGenerator|DSASigner|DHBasicAgreement)\b", "alg": "EC",
     "near": r"getByName\(\s*\"([^\"]+)\""},
    {"id": "java-bc-ed25519", "re": r"\bEd25519(?:KeyPairGenerator|Signer)\b", "alg": "Ed25519"},
    {"id": "java-bc-x25519", "re": r"\bX25519(?:KeyPairGenerator|Agreement)\b", "alg": "X25519"},
    {"id": "java-tls-namedgroups", "re": r"jdk\.tls\.namedGroups\"?\s*,\s*\"(?P<list>[^\"]+)\"", "usage": KEX, "strict": True},
]

PYTHON = [
    {"id": "py-rsa-generate", "re": r"\brsa\.generate_private_key\(", "alg": "RSA", "usage": GEN, "near": r"key_size\s*=\s*(\d+)"},
    {"id": "py-ec-curve", "re": r"\bec\.(?P<alg>SEC[PT]\d+[RK]\d|BrainpoolP\d+R1)\b"},
    {"id": "py-ecdsa", "re": r"\bec\.ECDSA\(", "alg": "ECDSA", "usage": SIG},
    {"id": "py-ecdh", "re": r"\bec\.ECDH\(", "alg": "ECDH", "usage": KEX},
    {"id": "py-okp", "re": r"\b(?P<alg>Ed25519|Ed448|X25519|X448)(?:Private|Public)Key\b"},
    {"id": "py-dsa", "re": r"\bdsa\.generate_private_key\(", "alg": "DSA", "usage": GEN, "near": r"key_size\s*=\s*(\d+)"},
    {"id": "py-dh", "re": r"\bdh\.generate_parameters\(", "alg": "DH", "usage": KEX, "near": r"key_size\s*=\s*(\d+)"},
    {"id": "py-rsa-padding", "re": r"\bpadding\.(?:OAEP|PKCS1v15)\(", "alg": "RSA"},
    {"id": "py-rsa-pss", "re": r"\bpadding\.PSS\(", "alg": "RSA", "usage": SIG},
    {"id": "py-pycryptodome-rsa", "re": r"\bRSA\.generate\(\s*(?P<bits>\d+)", "alg": "RSA", "usage": GEN},
    {"id": "py-pycryptodome-ecc", "re": r"\bECC\.generate\(\s*curve\s*=\s*['\"](?P<alg>[^'\"]+)", "usage": GEN, "strict": True},
    {"id": "py-pycryptodome-dsa", "re": r"\bDSA\.generate\(\s*(?P<bits>\d+)", "alg": "DSA", "usage": GEN},
    {"id": "py-paramiko-key", "re": r"\bparamiko\.(?P<alg>RSAKey|ECDSAKey|Ed25519Key|DSSKey)\b", "usage": SIG,
     "map": {"rsakey": "RSA", "ecdsakey": "ECDSA", "ed25519key": "Ed25519", "dsskey": "DSA"}},
    {"id": "py-ssl-ecdh-curve", "re": r"\.set_ecdh_curve\(\s*['\"](?P<alg>[^'\"]+)", "usage": KEX, "strict": True},
    {"id": "py-pq", "re": r"\b(?P<alg>MLKEM(?:512|768|1024)|MLDSA(?:44|65|87))(?:Private|Public)Key\b"},
    {"id": "py-hashlib", "re": r"\bhashlib\.(?P<alg>md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+)\("},
    {"id": "py-hashlib-new", "re": r"\bhashlib\.new\(\s*['\"](?P<alg>[^'\"]+)", "strict": True},
    {"id": "py-hashes", "re": r"\bhashes\.(?P<alg>MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_\d+)\("},
    {"id": "py-cipher", "re": r"\balgorithms\.(?P<alg>AES|AES128|AES256|TripleDES|ChaCha20|ARC4)\(",
     "map": {"tripledes": "3DES", "arc4": "RC4"}, "near": r"key_size\s*=\s*(\d{3})|generate_key\(\s*bit_length\s*=\s*(\d{3})"},
    {"id": "py-aead", "re": r"\b(?P<alg>AESGCM|AESCCM|ChaCha20Poly1305)\b(?:\(|\.generate_key)", "near": r"bit_length\s*=\s*(\d{3})"},
]

GO = [
    {"id": "go-rsa-generate", "re": r"\brsa\.GenerateKey\([^,]+,\s*(?P<bits>\d+)", "alg": "RSA", "usage": GEN},
    {"id": "go-rsa-sign", "re": r"\brsa\.(?:SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\(", "alg": "RSA", "usage": SIG},
    {"id": "go-rsa-encrypt", "re": r"\brsa\.(?:EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15)\(", "alg": "RSA", "usage": ENC},
    {"id": "go-ecdsa", "re": r"\becdsa\.(?:GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\(", "alg": "ECDSA", "usage": SIG,
     "near": r"elliptic\.(P\d{3})\(\)"},
    {"id": "go-ecdh", "re": r"\becdh\.(?P<alg>P256|P384|P521|X25519)\(\)", "usage": KEX},
    {"id": "go-ed25519", "re": r"\bed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\(", "alg": "Ed25519", "usage": SIG},
    {"id": "go-curve25519", "re": r"\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\(", "alg": "X25519", "usage": KEX},
    {"id": "go-tls-curve", "re": r"\btls\.(?P<alg>CurveP256|CurveP384|CurveP521|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519)\b", "usage": KEX},
    {"id": "go-mlkem", "re": r"\bmlkem\.(?:GenerateKey|NewDecapsulationKey|NewEncapsulationKey)(?P<alg>768|1024)\(", "usage": KEX,
     "map": {"768": "ML-KEM-768", "1024": "ML-KEM-1024"}},
    {"id": "go-ssh-keyalgo", "re": r"\bssh\.KeyAlgo(?P<alg>RSA\w*|DSA|ECDSA\d+|ED25519)\b", "usage": SIG},
    {"id": "go-x509-keyalgo", "re": r"\bx509\.(?P<alg>SHA\d+WithRSA(?:PSS)?|ECDSAWithSHA\d+|PureEd25519|DSAWithSHA\d+)\b", "usage": SIG},
    {"id": "go-hash", "re": r"\b(?P<alg>md5|sha1|sha256|sha512)\.(?:New|Sum\d*)\("},
    {"id": "go-sha384", "re": r"\bsha512\.(?:New384|Sum384)\(", "alg": "SHA-384"},
    {"id": "go-cipher", "re": r"\b(?P<alg>aes\.NewCipher|des\.NewTripleDESCipher|des\.NewCipher|rc4\.NewCipher|chacha20poly1305\.New)\(",
     "map": {"aes.newcipher": "AES", "des.newtripledescipher": "3DES", "des.newcipher": "DES", "rc4.newcipher": "RC4",
             "chacha20poly1305.new": "ChaCha20"}},
]

DOTNET = [
    {"id": "dotnet-rsa-create", "re": r"\bRSA\.Create\(\s*(?P<bits>\d+)?", "alg": "RSA", "near": r"KeySize\s*=\s*(\d+)"},
    {"id": "dotnet-rsa-provider", "re": r"\bnew\s+RSA(?:CryptoServiceProvider|Cng|OpenSsl)\(\s*(?P<bits>\d+)?", "alg": "RSA"},
    {"id": "dotnet-ecdsa", "re": r"\bECDsa(?:\.Create|Cng|OpenSsl)\b", "alg": "ECDSA", "usage": SIG, "near": r"NamedCurves\.(\w+)"},
    {"id": "dotnet-ecdh", "re": r"\bECDiffieHellman(?:\.Create|Cng|OpenSsl)\b", "alg": "ECDH", "usage": KEX, "near": r"NamedCurves\.(\w+)"},
    {"id": "dotnet-dsa", "re": r"\bDSA(?:\.Create|CryptoServiceProvider|Cng)\b", "alg": "DSA", "usage": SIG},
    {"id": "dotnet-cert-key", "re": r"\.Get(?P<alg>RSA|ECDsa|DSA|ECDiffieHellman)(?:Private|Public)Key\(",
     "map": {"ecdiffiehellman": "ECDH"}},
    {"id": "dotnet-pq", "re": r"\b(?P<alg>MLKem|MLDsa|SlhDsa)\.(?:GenerateKey|Import\w+)\(",
     "map": {"mlkem": "ML-KEM", "mldsa": "ML-DSA", "slhdsa": "SLH-DSA"}},
    {"id": "dotnet-hash", "re": r"\b(?P<alg>MD5|SHA1|SHA256|SHA384|SHA512)\.(?:Create|HashData|TryHashData)\("},
    {"id": "dotnet-hmac", "re": r"\bHMAC(?P<alg>MD5|SHA1|SHA256|SHA384|SHA512)\b"},
    {"id": "dotnet-cipher", "re": r"\b(?P<alg>Aes|AesGcm|AesCng|TripleDES|DES|RC2)(?:\.Create\(|CryptoServiceProvider\b)",
     "map": {"aesgcm": "AES", "aescng": "AES", "tripledes": "3DES", "rc2": "RC4"}, "near": r"KeySize\s*=\s*(\d{3})"},
]

NODE = [
    {"id": "node-generatekeypair", "re": r"\bgenerateKeyPair(?:Sync)?\(\s*['\"](?P<alg>[\w-]+)['\"]", "usage": GEN, "strict": True,
     "near": r"modulusLength\s*:\s*(\d+)|namedCurve\s*:\s*['\"]([^'\"]+)"},
    {"id": "node-sign", "re": r"\bcreate(?:Sign|Verify)\(\s*['\"](?P<alg>[^'\"]+)", "usage": SIG},
    {"id": "node-ecdh", "re": r"\bcreateECDH\(\s*['\"](?P<alg>[^'\"]+)", "usage": KEX, "strict": True},
    {"id": "node-rsa-encrypt", "re": r"\b(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\(", "alg": "RSA", "usage": ENC},
    {"id": "node-dh", "re": r"\b(?:createDiffieHellman|getDiffieHellman|createDiffieHellmanGroup)\(\s*['\"]?(?P<alg>\w+)", "usage": KEX,
     "map": {"modp1": "modp768", "modp2": "modp1024", "modp5": "modp1536", "modp14": "modp2048", "modp15": "modp3072",
             "modp16": "modp4096", "modp17": "modp6144", "modp18": "modp8192"}},
    {"id": "node-webcrypto", "re": r"\bname\s*:\s*['\"](?P<alg>RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP|ECDSA|ECDH|Ed25519|X25519|ML-KEM-\d+|ML-DSA-\d+)['\"]",
     "near": r"modulusLength\s*:\s*(\d+)|namedCurve\s*:\s*['\"]([^'\"]+)"},
    {"id": "node-tls-ecdhcurve", "re": r"\becdhCurve\s*:\s*['\"](?P<list>[^'\"]+)", "usage": KEX, "strict": True},
    {"id": "node-hash", "re": r"\bcreate(?:Hash|Hmac)\(\s*['\"](?P<alg>[^'\"]+)", "strict": True},
    {"id": "node-cipher", "re": r"\bcreate(?:Cipher|Decipher)(?:iv)?\(\s*['\"](?P<alg>[^'\"]+)", "strict": True},
    {"id": "node-webcrypto-sym", "re": r"\bname\s*:\s*['\"](?P<alg>AES-GCM|AES-CBC|AES-CTR|AES-KW|SHA-1|SHA-256|SHA-384|SHA-512)['\"]",
     "near": r"length\s*:\s*(\d{3})"},
]

C = [
    {"id": "c-openssl-rsa", "re": r"\bRSA_(?:generate_key(?:_ex)?|sign|verify|public_encrypt|private_decrypt|new)\(", "alg": "RSA",
     "near": r"RSA_generate_key(?:_ex)?\([^,]+,\s*(\d{3,5})"},
    {"id": "c-openssl-rsa-bits", "re": r"\b(?:EVP_RSA_gen\(|EVP_PKEY_CTX_set_rsa_keygen_bits\([^,]+,)\s*(?P<bits>\d+)", "alg": "RSA", "usage": GEN},
    {"id": "c-openssl-ec-key", "re": r"\bEC_KEY_(?:new_by_curve_name|generate_key)\(", "alg": "EC", "near": r"NID_(\w+)"},
    {"id": "c-openssl-nid", "re": r"\bNID_(?P<alg>X9_62_prime256v1|secp384r1|secp521r1|secp256k1|secp224r1|brainpoolP\d+r1|X25519|ED25519|X448|ED448)\b"},
    {"id": "c-openssl-evp-pkey", "re": r"\bEVP_PKEY_(?P<alg>RSA_PSS|RSA|EC|DSA|DH|X25519|ED25519|X448|ED448|ML_KEM_\d+|ML_DSA_\d+)\b"},
    {"id": "c-openssl-keygen-name", "re": r"\bEVP_PKEY_(?:Q_keygen|CTX_new_from_name)\([^;]*?\"(?P<alg>[A-Za-z][\w-]+)\"", "usage": GEN, "strict": True,
     "near": r"\"(P-\d{3}|prime256v1|secp\d+[rk]1)\"|,\s*(\d{4})\s*\)"},
    {"id": "c-openssl-groups", "re": r"\bSSL(?:_CTX)?_set1_(?:groups|curves)_list\([^,]+,\s*\"(?P<list>[^\"]+)\"", "usage": KEX, "strict": True},
    {"id": "c-openssl-dsa-dh", "re": r"\b(?P<alg>DSA|DH)_generate_parameters_ex\(", "near": r"generate_parameters_ex\([^,]+,\s*(\d{3,5})"},
    {"id": "c-libsodium-box", "re": r"\bcrypto_(?:box|kx|scalarmult)(?:_\w+)?\(", "alg": "X25519", "usage": KEX},
    {"id": "c-libsodium-sign", "re": r"\bcrypto_sign(?:_\w+)?\(", "alg": "Ed25519", "usage": SIG},
    {"id": "c-mbedtls", "re": r"\bmbedtls_(?P<alg>rsa|ecdsa|ecdh)_\w+\("},
    {"id": "c-openssl-digest", "re": r"\bEVP_(?P<alg>md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+)\("},
    {"id": "c-openssl-cipher", "re": r"\bEVP_(?P<alg>aes_(?:128|192|256)|des_ede3|des|rc4|chacha20)_?\w*\("},
    {"id": "c-openssl-fetch", "re": r"\bEVP_(?:MD|CIPHER)_fetch\([^;]*?\"(?P<alg>[A-Za-z0-9][\w-]+)\"", "strict": True},
]

RUST = [
    {"id": "rust-crate-use", "re": r"\buse\s+(?P<alg>rsa|p256|p384|p521|k256|ecdsa|x25519_dalek|ed25519_dalek|ml_kem|ml_dsa|slh_dsa|md5|sha1|aes|des|rc4|chacha20poly1305)\b",
     "map": {"p256": "P-256", "p384": "P-384", "p521": "P-521", "k256": "secp256k1", "x25519_dalek": "X25519",
             "ed25519_dalek": "Ed25519", "ml_kem": "ML-KEM", "ml_dsa": "ML-DSA", "slh_dsa": "SLH-DSA",
             "sha1": "SHA-1", "des": "3DES", "chacha20poly1305": "ChaCha20"}},
    {"id": "rust-sha2", "re": r"\b(?P<alg>Sha224|Sha256|Sha384|Sha512)::(?:new|digest)\("},
    {"id": "rust-aes", "re": r"\b(?P<alg>Aes128|Aes192|Aes256)\w*::"},
    {"id": "rust-rsa-new", "re": r"\bRsaPrivateKey::new\([^,]+,\s*(?P<bits>\d+)", "alg": "RSA", "usage": GEN},
    {"id": "rust-ring-signature", "re": r"\bsignature::(?P<alg>RSA_\w+|ECDSA_P256\w+|ECDSA_P384\w+|ED25519)\b", "usage": SIG},
    {"id": "rust-ring-agreement", "re": r"\bagreement::(?P<alg>X25519|ECDH_P256|ECDH_P384)\b", "usage": KEX},
    {"id": "rust-rustls-kx", "re": r"\bkx_group::(?P<alg>X25519MLKEM768|SECP256R1MLKEM768|MLKEM768|X25519|SECP256R1|SECP384R1)\b", "usage": KEX},
]

CARGO = [
    {"id": "rust-cargo-dependency", "re": r"^(?P<alg>rsa|p256|p384|p521|k256|ecdsa|x25519-dalek|ed25519-dalek|ml-kem|ml-dsa|slh-dsa)\s*=",
     "map": {"p256": "P-256", "p384": "P-384", "p521": "P-521", "k256": "secp256k1"}},
]

# Règles valables dans tout fichier texte.
# Mots qui signalent une liste de refus : l'algorithme cité n'y est pas utilisé.
# L'identifiant de refus doit introduire la liste où l'algorithme est cité (`refused = ['RS256', …`) :
# un mot de refus ailleurs sur la ligne, ou en commentaire après, ne compte pas.
REFUSAL = (r"(?i)(?:refus|reject|den(?:y|ied)|forbid|block|blacklist|disallow|not[_ -]?allowed|unsupported|insecure"
           r"|banned|interdit|exclu)\w*\s*[:=(]\s*[\[({]?\s*(?:['\"][\w-]+['\"]\s*,\s*)*$")

GENERIC = [
    {"id": "jwt-alg", "re": r"['\"](?P<alg>RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA)['\"]", "usage": SIG,
     "unless": REFUSAL},
    {"id": "jwt-hmac", "re": r"['\"](?P<alg>HS256|HS384|HS512)['\"]", "unless": REFUSAL},
    {"id": "xmldsig-uri", "re": r"xmldsig(?:-more)?#(?P<alg>(?:rsa|ecdsa|dsa)-sha\d+)", "usage": SIG},
    {"id": "jwk-kty", "re": r"\"kty\"\s*:\s*\"(?P<alg>RSA|EC|OKP)\"", "kind": "key", "map": {"okp": "EC"},
     "near": r"\"crv\"\s*:\s*\"([^\"]+)\""},
    {"id": "ssh-public-key", "re": r"(?<![\w-])(?P<alg>ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d{3})\s+AAAA", "usage": SIG, "kind": "key"},
    {"id": "pem-private-key", "re": r"-----BEGIN (?P<alg>RSA|EC|DSA) PRIVATE KEY-----", "kind": "key"},
    {"id": "pem-private-key-opaque", "re": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
     "hint": "Clé privée dans le dépôt : lire son type avec crypto-inventory-pki, et signaler sa présence (elle ne devrait pas être versionnée)."},
    {"id": "pem-certificate", "re": r"-----BEGIN CERTIFICATE-----",
     "hint": "Certificat dans le dépôt : l'inventorier avec crypto-inventory-pki."},
    # Mode ECB : seulement sous une forme de code (`modes.ECB`, `MODE_ECB`, `aes-128-ecb`), jamais le mot seul.
    {"id": "mode-ecb", "re": r"(?:MODE_|\bmodes\.|CipherMode\.)(?P<alg>ECB)\b"},
    {"id": "cipher-ecb-name", "re": r"(?i)(?<![\w/-])(?P<alg>(?:aes|des3?|3des|des-ede3?)[-_]?(?:128|192|256)?[-_]ecb)(?![\w-])"},
]

BY_EXTENSION = {
    ".java": JAVA, ".kt": JAVA, ".kts": JAVA, ".scala": JAVA, ".groovy": JAVA,
    ".py": PYTHON,
    ".go": GO,
    ".cs": DOTNET, ".vb": DOTNET, ".fs": DOTNET,
    ".js": NODE, ".mjs": NODE, ".cjs": NODE, ".ts": NODE, ".tsx": NODE, ".jsx": NODE,
    ".c": C, ".h": C, ".cc": C, ".cpp": C, ".cxx": C, ".hpp": C, ".m": C, ".mm": C,
    ".rs": RUST,
}
BY_NAME = {"cargo.toml": CARGO}
LANGUAGE = {id(JAVA): "java", id(PYTHON): "python", id(GO): "go", id(DOTNET): "dotnet",
            id(NODE): "node", id(C): "c", id(RUST): "rust", id(CARGO): "rust"}
