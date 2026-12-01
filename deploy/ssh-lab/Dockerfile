# 隔离的 OpenSSH 靶机（#28）：仅供集成测试。口令与私钥都是公开的测试凭据，不要用于任何真实环境。
FROM alpine:3.20
RUN apk add --no-cache openssh-server openssh-keygen openssh-client-default bash procps coreutils \
 && adduser -D -s /bin/bash touchad \
 && echo 'touchad:touchad-lab-pw' | chpasswd \
 && mkdir -p /home/touchad/.ssh /etc/touchad-lab /var/run/sshd \
 && chmod 700 /home/touchad/.ssh \
 && chown touchad:touchad /home/touchad/.ssh
COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY rotate-hostkey.sh /usr/local/bin/rotate-hostkey.sh
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/rotate-hostkey.sh
EXPOSE 22
HEALTHCHECK --interval=2s --timeout=3s --retries=30 CMD ssh-keyscan -T 2 -p 22 127.0.0.1 2>/dev/null | grep -q ssh-ed25519
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
