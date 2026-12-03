KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
kpg.initialize(2048);
Signature s = Signature.getInstance("SHA256withECDSA");
KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
ec.initialize(new ECGenParameterSpec("secp256r1"));
KeyGenerator kg = KeyGenerator.getInstance("AES");
KEM kem = KEM.getInstance("ML-KEM-768");
Signature x = Signature.getInstance("FooBar");
