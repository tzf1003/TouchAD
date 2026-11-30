#!/bin/bash
# 证书轮换（仅 dc-rotate 靶场用，#60 的 pin 测试）：
#   rotate-cert.sh stage newkey|samekey   生成待启用的自签名证书到 next/（newkey=换密钥，samekey=沿用当前密钥换发）
#   rotate-cert.sh activate               把 next/ 换成正在使用的证书（之后需重启容器让 Samba 重新加载）
#   rotate-cert.sh reset                  还原镜像构建时的证书
# CA 私钥在构建时已丢弃，所以新证书是自签名的——正好用来模拟「证书轮换后不再被原 CA 信任」；pin 模式只看公钥。
set -euo pipefail
D=/etc/touchad-lab/tls
cd "$D"
case "${1:-}" in
  stage)
    mkdir -p next
    case "${2:-}" in
      newkey)  openssl req -newkey rsa:2048 -nodes -keyout next/key.pem -out next/server.csr -subj "/O=TouchAD Lab/CN=dc1.lab.touchad.test" ;;
      samekey) cp key.pem next/key.pem; openssl req -new -key next/key.pem -out next/server.csr -subj "/O=TouchAD Lab/CN=dc1.lab.touchad.test" ;;
      *) echo "用法：$0 stage newkey|samekey" >&2; exit 2 ;;
    esac
    printf 'subjectAltName=DNS:dc1.lab.touchad.test,DNS:lab.touchad.test,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n' > next/san.ext
    openssl x509 -req -in next/server.csr -signkey next/key.pem -out next/cert.pem -days 30 -extfile next/san.ext
    rm -f next/server.csr next/san.ext
    chmod 600 next/key.pem ;;
  activate) cp next/cert.pem cert.pem; cp next/key.pem key.pem; chmod 600 key.pem ;;
  reset)    cp orig/cert.pem cert.pem; cp orig/key.pem key.pem; chmod 600 key.pem ;;
  *) echo "用法：$0 stage|activate|reset" >&2; exit 2 ;;
esac
