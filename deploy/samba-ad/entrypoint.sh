#!/bin/bash
# 首次启动：provision 域 → 启动 samba → 灌入测试对象；之后只启动 samba。
set -euo pipefail

REALM="${REALM:-LAB.TOUCHAD.TEST}"
DOMAIN="${DOMAIN:-LAB}"
HOSTNAME_SHORT="${DC_NAME:-DC1}"
ADMIN_PASS="${ADMIN_PASS:-TouchAD-Lab-Admin1!}"
# allow_sasl_over_tls：明文上不接受简单绑定与未签名的 SASL，TLS 上两者都接受（贴近 Windows 域控的「要求签名」配置，
#   也是 go-ldap 的 Kerberos 路径唯一能通过的服务器侧配置——它没有 SASL 签名/封装）
# yes：Samba 默认，TLS 上也拒绝未签名的 GSSAPI（用来确认「Kerberos 只走 TLS」在这种服务器上不可用）
# no ：宽松，明文上也接受简单绑定（用来验证客户端自己不在明文连接上发口令）
STRONG_AUTH="${LDAP_STRONG_AUTH:-allow_sasl_over_tls}"

SAMBA_PRIVATE=/var/lib/samba/private
if [ ! -f "$SAMBA_PRIVATE/sam.ldb" ]; then
  rm -f /etc/samba/smb.conf
  samba-tool domain provision \
    --use-rfc2307 --realm="$REALM" --domain="$DOMAIN" --server-role=dc \
    --dns-backend=SAMBA_INTERNAL --adminpass="$ADMIN_PASS" --host-name="$HOSTNAME_SHORT" \
    --option="dns forwarder = 127.0.0.1" \
    --option="tls enabled = yes" \
    --option="tls cafile = /etc/touchad-lab/tls/ca.pem" \
    --option="tls certfile = /etc/touchad-lab/tls/cert.pem" \
    --option="tls keyfile = /etc/touchad-lab/tls/key.pem" \
    --option="log level = ${SAMBA_LOG_LEVEL:-1}"
  # provision 的 --option 不会把这一项写进 smb.conf（实测），所以显式写入 [global]。
  sed -i "/^\[global\]/a\\\tldap server require strong auth = ${STRONG_AUTH}" /etc/samba/smb.conf
  cp "$SAMBA_PRIVATE/krb5.conf" /etc/krb5.conf
  touch /var/lib/samba/.needs-seed
fi

samba --foreground --no-process-group &
SAMBA_PID=$!
trap 'kill -TERM $SAMBA_PID 2>/dev/null || true' TERM INT

# 等 LDAP 就绪后再灌数据。
for _ in $(seq 1 60); do
  if ldapsearch -x -H ldap://127.0.0.1 -s base -b '' namingContexts >/dev/null 2>&1; then break; fi
  sleep 1
done

if [ -f /var/lib/samba/.needs-seed ]; then
  /usr/local/bin/seed.sh
  rm -f /var/lib/samba/.needs-seed
  touch /var/lib/samba/.seeded
fi

wait $SAMBA_PID
