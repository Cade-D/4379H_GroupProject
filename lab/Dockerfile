FROM alpine:3.20

# Use Alpine's OpenSSH client and server for the strict-KEX comparison.
RUN apk add --no-cache openssh-client openssh-server

# Generate fresh host keys when the disposable server starts; no credentials
# are configured for password or keyboard-interactive authentication.
CMD ["sh", "-c", "ssh-keygen -A && exec /usr/sbin/sshd -D -e -p 22 -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no"]
