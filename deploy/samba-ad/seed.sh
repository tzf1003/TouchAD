#!/bin/bash
# 灌入测试对象。口令全部是公开的测试口令，仅用于此隔离靶场，不得在任何真实环境复用。
# Phase 2 的大规模数据（≥5000 对象）由 #22 通过 SEED_EXTRA 入口追加。
set -euo pipefail

PASS="${TEST_USER_PASS:-TouchAD-Lab-User1!}"
BASEDN="$(ldbsearch -H /var/lib/samba/private/sam.ldb -s base -b '' defaultNamingContext 2>/dev/null | awk '/^defaultNamingContext:/{print $2}')"

st() { samba-tool "$@" >/dev/null; }

# OU 结构
st ou create "OU=Corp"
st ou create "OU=Users,OU=Corp"
st ou create "OU=Servers,OU=Corp"
st ou create "OU=Workstations,OU=Corp"
st ou create "OU=Groups,OU=Corp"

# 用户（alice 为普通用户，bob 在 IT-Admins，svc-ldap 是只读绑定账号，locked 用于失败场景）
st user create alice "$PASS" --userou="OU=Users,OU=Corp" --given-name=Alice --surname=Anderson --mail-address=alice@lab.touchad.test
st user create bob "$PASS" --userou="OU=Users,OU=Corp" --given-name=Bob --surname=Brown --mail-address=bob@lab.touchad.test
st user create svc-ldap "$PASS" --userou="OU=Users,OU=Corp" --description="只读绑定账号"
st user create locked "$PASS" --userou="OU=Users,OU=Corp"
st user disable locked

# 组
st group add "IT-Admins" --groupou="OU=Groups,OU=Corp"
st group add "Developers" --groupou="OU=Groups,OU=Corp"
st group addmembers "IT-Admins" bob
st group addmembers "Developers" alice,bob

# 计算机
st computer create WS01 --computerou="OU=Workstations,OU=Corp" --description="测试工作站"
st computer create SRV01 --computerou="OU=Servers,OU=Corp" --description="测试服务器"

# 带 SPN 的服务账号，用于 Kerberos 相关场景
st user create svc-http "$PASS" --userou="OU=Users,OU=Corp"
st spn add "HTTP/web.lab.touchad.test" svc-http

# Phase 2 数据（#22）：大 OU、嵌套/大成员组、各种 OS 的计算机、GPO、委派账号、带值的机密属性。
# 只在 dc-strict 上开启（SEED_PHASE2=1）；其余域控不需要，省下约 40 秒启动时间。
if [ "${SEED_PHASE2:-}" = "1" ]; then /usr/local/bin/seed-phase2.sh "$BASEDN"; fi

# 额外灌入：若提供 SEED_EXTRA 脚本则执行
if [ -n "${SEED_EXTRA:-}" ] && [ -x "$SEED_EXTRA" ]; then "$SEED_EXTRA" "$BASEDN"; fi

echo "seed done: $BASEDN"
