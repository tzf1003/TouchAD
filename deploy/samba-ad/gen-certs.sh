#!/bin/bash
# 在镜像构建时生成靶场专用的 CA 与带 SAN 的服务器证书。
# 为什么不用 Samba 自带的临时证书：它只有 CN、没有 SAN，Go 的主机名校验（只认 SAN）会拒绝它，
# 无法测试「正确的 CA + 正确主机名」这条正常路径。私钥只存在于镜像内，不入库；
# 测试经 `docker compose cp` 取出 ca.pem（公钥证书）。
set -euo pipefail
OUT=/etc/touchad-lab/tls
mkdir -p "$OUT"
cd "$OUT"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 3650 \
  -subj "/O=TouchAD Lab/CN=TouchAD Lab Test CA (not for production)" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey rsa:2048 -nodes -keyout key.pem -out server.csr -subj "/O=TouchAD Lab/CN=dc1.lab.touchad.test"
printf 'subjectAltName=DNS:dc1.lab.touchad.test,DNS:lab.touchad.test,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n' > san.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out cert.pem -days 3650 -extfile san.ext
rm -f ca.key server.csr san.ext ca.srl   # 丢弃 CA 私钥：证书不可再签发
chmod 600 key.pem
# 备份出厂证书：证书轮换测试（rotate-cert.sh）结束后可 reset 回来。
mkdir -p "$OUT/orig" && cp cert.pem key.pem "$OUT/orig/"
