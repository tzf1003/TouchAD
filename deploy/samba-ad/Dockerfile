# 隔离的 Samba AD DC 靶场镜像（仅用于开发与 CI 集成测试，禁止指向生产环境）。
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends samba samba-ad-provision samba-dsdb-modules samba-vfs-modules winbind krb5-user ldap-utils ldb-tools openssl ca-certificates iproute2 \
 && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh seed.sh gen-certs.sh rotate-cert.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/*.sh && /usr/local/bin/gen-certs.sh

VOLUME ["/var/lib/samba"]
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
