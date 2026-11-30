# 隔离的 Samba AD DC 靶场镜像（仅用于开发与 CI 集成测试，禁止指向生产环境）。
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
# apt 在 CI runner 上偶发连不上 archive.ubuntu.com（InRelease 全部 Ign → Unable to locate package）。
# 内置重试：先设 Acquire::Retries / 超时，再整体重试 update+install，三次失败后切到 GitHub runner 同源的 Azure 镜像再试。
ENV APT_PKGS="samba samba-ad-provision samba-dsdb-modules samba-vfs-modules winbind krb5-user ldap-utils ldb-tools openssl ca-certificates iproute2"
RUN printf 'Acquire::Retries "5";\nAcquire::http::Timeout "20";\nAcquire::https::Timeout "20";\nAcquire::ForceIPv4 "true";\n' > /etc/apt/apt.conf.d/80-retries \
 && install_all() { apt-get update && apt-get install -y --no-install-recommends $APT_PKGS; } \
 && ok=0 \
 && for i in 1 2 3; do if install_all; then ok=1; break; fi; echo "apt 第 $i 次失败，稍后重试" >&2; sleep $((i * 10)); done \
 && if [ "$ok" != 1 ]; then \
      echo "切换到备用镜像 azure.archive.ubuntu.com" >&2; \
      sed -i 's|http://archive.ubuntu.com/ubuntu|http://azure.archive.ubuntu.com/ubuntu|g; s|http://security.ubuntu.com/ubuntu|http://azure.archive.ubuntu.com/ubuntu|g' /etc/apt/sources.list.d/ubuntu.sources \
      && for i in 1 2 3; do if install_all; then ok=1; break; fi; sleep $((i * 10)); done; \
    fi \
 && [ "$ok" = 1 ] \
 && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh seed.sh seed-phase2.sh gen-certs.sh rotate-cert.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/*.sh && /usr/local/bin/gen-certs.sh

VOLUME ["/var/lib/samba"]
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
