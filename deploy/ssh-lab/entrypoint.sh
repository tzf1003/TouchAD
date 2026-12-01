#!/bin/bash
# 每次容器启动：生成主机密钥与两把测试用户私钥（无口令 / 带口令），以前台 sshd 运行。
set -euo pipefail
ssh-keygen -A >/dev/null
K=/etc/touchad-lab
if [ ! -f "$K/id_ed25519" ]; then
  ssh-keygen -q -t ed25519 -N '' -C touchad-lab -f "$K/id_ed25519"
  ssh-keygen -q -t ed25519 -N 'lab-key-pass' -C touchad-lab-enc -f "$K/id_ed25519_enc"
  ssh-keygen -q -t rsa -b 3072 -N '' -C touchad-lab-rsa -f "$K/id_rsa"
  cat "$K/id_ed25519.pub" "$K/id_ed25519_enc.pub" "$K/id_rsa.pub" > /home/touchad/.ssh/authorized_keys
  chown touchad:touchad /home/touchad/.ssh/authorized_keys
  chmod 600 /home/touchad/.ssh/authorized_keys
  chmod 644 "$K"/*   # 测试经 docker compose cp 取出私钥：只有一次性的测试密钥
fi
exec /usr/sbin/sshd -D -e
