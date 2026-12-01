#!/bin/bash
# 重新生成服务器主机密钥并让 sshd 重新加载（#28 主机密钥变更测试）。
set -euo pipefail
rm -f /etc/ssh/ssh_host_*
ssh-keygen -A >/dev/null
kill -HUP "$(cat /var/run/sshd.pid 2>/dev/null || pgrep -o -x sshd)"
sleep 1
