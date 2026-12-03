FROM nginx:1.29
RUN apt-get update -qq && apt-get install -y -qq openssh-server >/dev/null && mkdir -p /run/sshd /c && ssh-keygen -A
COPY *.pem *.key /c/
COPY a.conf /etc/nginx/conf.d/a.conf
RUN printf 'Port 2222\nKexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n' > /etc/ssh/legacy_config
CMD /usr/sbin/sshd && /usr/sbin/sshd -f /etc/ssh/legacy_config && nginx -g 'daemon off;'
