from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
key = rsa.generate_private_key(public_exponent=65537,
    key_size=3072)
k2 = ec.generate_private_key(ec.SECP384R1())
k3 = ed25519.Ed25519PrivateKey.generate()
token = jwt.encode(payload, key, algorithm="ES256")
