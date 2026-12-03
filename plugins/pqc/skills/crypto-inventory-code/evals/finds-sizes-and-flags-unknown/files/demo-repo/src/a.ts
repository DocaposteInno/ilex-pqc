const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
