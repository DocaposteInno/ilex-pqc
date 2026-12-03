Serveur de démonstration de ce cas.

Générer deux certificats auto-signés à côté du Dockerfile (rsa2048.pem + rsa.key, mldsa65.pem + mldsa.key, avec OpenSSL 3.5), puis :

    docker build -t pqc-demo . && docker run -d --name pqc-demo -p 8441-8443:8441-8443 -p 2201:22 -p 2222:2222 pqc-demo
