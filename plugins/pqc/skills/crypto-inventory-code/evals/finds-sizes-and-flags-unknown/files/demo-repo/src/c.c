EVP_PKEY *p = EVP_RSA_gen(2048);
SSL_CTX_set1_groups_list(ctx, "X25519:P-256");
crypto_sign_detached(sig, NULL, m, mlen, sk);
