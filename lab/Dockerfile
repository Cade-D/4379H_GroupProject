FROM alpine:3.20

RUN apk add --no-cache openssh-client openssh-server

CMD ["sh", "-c", "ssh-keygen -A && exec /usr/sbin/sshd -D -e -p 22 -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no"]
