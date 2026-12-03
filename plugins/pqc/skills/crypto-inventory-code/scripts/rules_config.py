"""Règles sur les fichiers de configuration (serveurs web, SSH, IPsec, Wi-Fi, JVM, OpenSSL).

Copie identique dans crypto-inventory-code et crypto-audit-host.
Chaque directive listée porte une liste d'algorithmes asymétriques : `strict` classe UNKNOWN
un nom non reconnu plutôt que de l'ignorer.
"""

KEX, SIG = "key-exchange", "signature"

RULES = [
    {"id": "nginx-ssl-ecdh-curve", "re": r"(?:^|[;{\s])(?:ssl_ecdh_curve|ssl_conf_command\s+(?:Groups|Curves))\s+(?P<list>[^;#]+);", "usage": KEX, "strict": True},
    {"id": "apache-openssl-groups", "re": r"^\s*SSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+(?P<list>\S+)", "usage": KEX, "strict": True},
    {"id": "haproxy-curves", "re": r"\b(?:ssl-default-(?:bind|server)-curves|curves)\s+(?P<list>[\w:.-]+)", "usage": KEX, "strict": True},
    {"id": "envoy-ecdh-curves", "re": r"\becdh_curves\s*:\s*\[?(?P<list>[^\]\n#]+)", "usage": KEX, "strict": True},
    {"id": "openssl-cnf-groups", "re": r"^\s*(?:Groups|Curves)\s*=\s*(?P<list>[^#\n]+)", "usage": KEX, "strict": True},
    {"id": "openssl-cnf-sigalgs", "re": r"^\s*SignatureAlgorithms\s*=\s*(?P<list>[^#\n]+)", "usage": SIG},
    {"id": "ssh-kexalgorithms", "re": r"^\s*KexAlgorithms\s+(?P<list>\S+)", "usage": KEX, "strict": True, "flags": 2, "removal_prefix": True},
    {"id": "ssh-key-algorithms", "re": r"^\s*(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms|HostbasedAcceptedAlgorithms)\s+(?P<list>\S+)", "usage": SIG, "strict": True, "flags": 2, "removal_prefix": True},
    {"id": "ssh-ciphers-macs", "re": r"^\s*(?:Ciphers|MACs)\s+(?P<list>\S+)", "flags": 2, "removal_prefix": True},
    # Suites TLS 1.2. Le mot `ciphers` nu n'est lu qu'en tête de ligne (stunnel) ou sur une ligne
    # `bind`/`server` de HAProxy : ailleurs c'est du texte.
    {"id": "tls12-ciphers", "re": r"(?:(?:^|[;{\s])(?:ssl_ciphers|SSLCipherSuite(?!\s+TLSv1\.3)|ssl-default-(?:bind|server)-ciphers)\s+|^\s*CipherString\s*=\s*|^\s*ciphers\s*=\s*|^\s*(?:bind|server)\s.*\sciphers\s+)[\"']?(?P<list>[\w:!+@-]+)", "symmetric": True},
    {"id": "tls-ciphersuites", "re": r"(?:^|[;{\s])(?:ssl_conf_command\s+Ciphersuites|SSLCipherSuite\s+TLSv1\.3|ssl-default-bind-ciphersuites|Ciphersuites\s*=)\s*(?P<list>[\w:-]+)"},
    {"id": "wifi-key-mgmt", "re": r"^\s*wpa_key_mgmt\s*=\s*(?P<list>[^#\n]+)", "usage": KEX,
     "map": {"sae": "ecdh-p256", "ft-sae": "ecdh-p256", "owe": "ecdh-p256", "sae-ext-key": "ecdh-p384",
             "wpa-eap-suite-b": "ecdh-p256", "wpa-eap-suite-b-192": "ecdh-p384"}},
    {"id": "wifi-groups", "re": r"^\s*(?:sae_groups|owe_groups)\s*=\s*(?P<list>[\d ]+)", "usage": KEX,
     "map": {"19": "ecdh-p256", "20": "ecdh-p384", "21": "ecdh-p521", "15": "modp3072", "14": "modp2048"}},
    {"id": "wifi-ciphers", "re": r"^\s*(?:rsn_pairwise|wpa_pairwise|pairwise|group|group_cipher)\s*=\s*(?P<list>[^#\n]+)",
     "map": {"ccmp": "aes-128", "gcmp": "aes-128", "ccmp-256": "aes-256", "gcmp-256": "aes-256", "tkip": "rc4", "wep104": "rc4", "wep40": "rc4"}},
    {"id": "strongswan-proposals", "re": r"^\s*(?:proposals|esp_proposals|ike|esp)\s*=\s*(?P<list>[^#\n]+)",
     "split": "-", "asym_usage": KEX},
    {"id": "jdk-tls-namedgroups", "re": r"jdk\.tls\.namedGroups\s*=\s*\"?(?P<list>[\w,\s.-]+)", "usage": KEX, "strict": True},
    {"id": "go-tls-curve-env", "re": r"GODEBUG\s*=.*tlsmlkem=0", "alg": "X25519", "usage": KEX},
    {"id": "tls-protocols", "re": r"(?:^|[;{\s])(?:ssl_protocols|SSLProtocol)\s+(?![^;#\n]*TLSv1\.3)(?![^;#\n]*\ball\b)[^;#\n]+", "flags": 2,
     "hint": "TLS 1.3 n'est pas activé ici : aucun échange de clés hybride n'est possible (RFC 10024 ne vaut que pour TLS 1.3)."},
    {"id": "certificate-path", "re": r"(?:^|[;{\s])(?:ssl_certificate|SSLCertificateFile|SSLCACertificateFile|HostCertificate)\s+\S+",
     "hint": "Certificat référencé : l'inventorier avec la skill crypto-inventory-pki."},
    {"id": "wifi-psk-only", "re": r"^\s*wpa_key_mgmt\s*=\s*(?:WPA-PSK(?:-SHA256)?\s*)+$",
     "hint": "Wi-Fi en clé partagée (WPA2-PSK) : pas d'asymétrique dans la poignée de main, mais pas de confidentialité persistante ; WPA3 (SAE) en apporte une, sur courbe elliptique classique."},
    {"id": "wifi-eap", "re": r"^\s*wpa_key_mgmt\s*=.*WPA-EAP",
     "hint": "Wi-Fi d'entreprise (EAP) : l'authentification repose sur des certificats (serveur RADIUS, clients) à inventorier avec crypto-inventory-pki."},
    {"id": "ssh-hostkey-path", "re": r"^\s*HostKey\s+\S+", "flags": 2,
     "hint": "Clé d'hôte SSH référencée : lire son type avec la skill crypto-inventory-pki (fichier .pub)."},
]

# Fichiers lus comme configuration : par extension, ou par nom quand il n'y en a pas.
EXTENSIONS = {".conf", ".cfg", ".cnf", ".config", ".yaml", ".yml", ".j2", ".tpl", ".tmpl",
              ".properties", ".security", ".toml", ".ini", ".env", ".sh", ".tf", ".service"}
NAMES = {"sshd_config", "ssh_config", "dockerfile", "caddyfile", "haproxy.cfg", "java.security",
         "ipsec.conf", "swanctl.conf", "openssl.cnf", "hostapd.conf", "wpa_supplicant.conf"}
