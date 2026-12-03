k, _ := rsa.GenerateKey(rand.Reader, 4096)
e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
