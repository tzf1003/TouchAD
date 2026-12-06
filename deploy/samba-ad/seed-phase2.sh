#!/bin/bash
# Phase 2 靶场数据（#22）。口令/机密值全部是公开的测试数据，仅用于此隔离靶场，不得在任何真实环境复用。
#
# 幂等：每一段先检查对象是否已存在，存在则跳过，所以既可以由 seed.sh 在首次启动时调用，
# 也可以对一个已在运行的旧靶场重跑（docker compose exec dc-strict seed-phase2.sh），不需要 down -v。
# 大批量对象用 ldbadd 一次性灌入（sam.ldb 事务），不逐条走 samba-tool；5000 个对象只需几秒。
#
# 数据一览（详见 deploy/samba-ad/README.md「Phase 2 数据」）：
#   OU=P2Bulk                      5000 个 contact（bulk00000…bulk04999），分页/性能验收
#   OU=P2Lab                       其余 Phase 2 数据的根，下设：
#     OU=Accounts                  p2-helpdesk（委派账号）、p2-limited（无任何委派）、p2-secret-reader（可读机密属性）、p2-nested
#     OU=Groups                    嵌套组 P2-Nest-L1…L4、成环组 P2-Cycle-A/B、大成员组 P2-BigGroup（1600 个成员；Samba 不像 Windows 那样分段返回，范围检索的续取逻辑见 ldapx 单测与 #82）、超大成员组 P2-HugeGroup（6000 个成员，导出完整性 #86）
#     OU=P2HugeMembers             P2-HugeGroup 的另外 1000 个成员（huge00000…huge00999）；其余 5000 个成员取自 OU=P2Bulk
#     OU=Computers                 不同 OS 属性的计算机（Windows 10/11、Server 2012R2/2019/2022、Ubuntu、macOS、未登记 OS、已禁用）
#     OU=Delegated                 委派给 p2-helpdesk 的 OU：只能重置口令与改 description/telephoneNumber/pwdLastSet/lockoutTime
#     OU=Secrets                   带值的敏感属性：ms-Mcs-AdmPwd（LAPS，靶场自行扩展架构）、msFVE-RecoveryPassword（BitLocker）；p2-secret-reader 对该 OU 有 CONTROL_ACCESS
#     OU=Policy                    GPO 链接目标（链接了 2 个 GPO：一个启用/强制，一个禁用）
set -euo pipefail

BASEDN="${1:-}"
LDB=/var/lib/samba/private/sam.ldb
PASS="${TEST_USER_PASS:-TouchAD-Lab-User1!}"
if [ -z "$BASEDN" ]; then
  BASEDN="$(ldbsearch -H "$LDB" -s base -b '' defaultNamingContext 2>/dev/null | awk '/^defaultNamingContext:/{print $2}')"
fi
SCHEMA="CN=Schema,CN=Configuration,$BASEDN"
LAB="OU=P2Lab,$BASEDN"
T0=$(date +%s)

st() { samba-tool "$@" >/dev/null; }
# 已是成员就跳过（重跑安全）。
addmem() { samba-tool group listmembers "$1" 2>/dev/null | grep -qx "$2" || st group addmembers "$1" "$2"; }
have() { ldbsearch -H "$LDB" -s base -b "$1" dn 2>/dev/null | grep -q '^dn:'; }
sid_of() { ldbsearch -H "$LDB" -b "$BASEDN" "(sAMAccountName=$1)" objectSid 2>/dev/null | awk '/^objectSid:/{print $2}'; }
ou() { have "OU=$1,$2" || ldbadd -H "$LDB" >/dev/null <<EOF
dn: OU=$1,$2
objectClass: top
objectClass: organizationalUnit
EOF
}
step() { echo "seed-phase2: $* (+$(( $(date +%s) - T0 ))s)"; }

# ---------------------------------------------------------------- 1. 架构扩展：LAPS 的两个属性
# Samba 自带架构没有 ms-Mcs-AdmPwd。这里按 Microsoft LAPS（legacy）的定义扩展：OID 与 AdmPwd.PS 的架构扩展一致，
# searchFlags 904 含机密位 0x80，所以非管理员（没有 CONTROL_ACCESS）连属性都读不到——和真实 AD 上的 LAPS 一样。
# 写架构需要 smb.conf 里的 dsdb:schema update allowed；只在这一步临时打开，写完即还原。
# 哨兵取该段最后一步（Computer 类已带 mayContain），中途失败重跑会从缺的那一步补起。
computer_has_laps() { ldbsearch -H "$LDB" -s base -b "CN=Computer,$SCHEMA" mayContain 2>/dev/null | grep -qi '^mayContain: ms-Mcs-AdmPwdExpirationTime$'; }
restore_smbconf() { sed -i '/dsdb:schema update allowed/d' /etc/samba/smb.conf; }
if ! computer_has_laps; then
  step "扩展架构：ms-Mcs-AdmPwd / ms-Mcs-AdmPwdExpirationTime"
  trap restore_smbconf EXIT   # 任何一步失败（set -e）也要把开关还原
  sed -i '/^\[global\]/a\\tdsdb:schema update allowed = yes' /etc/samba/smb.conf
  if ! have "CN=ms-Mcs-AdmPwd,$SCHEMA"; then
  ldbmodify -H "$LDB" >/dev/null <<EOF
dn: CN=ms-Mcs-AdmPwd,$SCHEMA
changetype: add
objectClass: top
objectClass: attributeSchema
attributeID: 1.2.840.113556.1.8000.2554.50051.45980.28112.18903.35903.6685103.1224907.2.2
cn: ms-Mcs-AdmPwd
instanceType: 4
lDAPDisplayName: ms-Mcs-AdmPwd
adminDisplayName: ms-Mcs-AdmPwd
adminDescription: ms-Mcs-AdmPwd
attributeSyntax: 2.5.5.5
oMSyntax: 22
isSingleValued: TRUE
searchFlags: 904
schemaIDGUID:: lFRJW5rKnUOFqCcRRAEVTw==
showInAdvancedViewOnly: TRUE

dn: CN=ms-Mcs-AdmPwdExpirationTime,$SCHEMA
changetype: add
objectClass: top
objectClass: attributeSchema
attributeID: 1.2.840.113556.1.8000.2554.50051.45980.28112.18903.35903.6685103.1224907.2.1
cn: ms-Mcs-AdmPwdExpirationTime
instanceType: 4
lDAPDisplayName: ms-Mcs-AdmPwdExpirationTime
adminDisplayName: ms-Mcs-AdmPwdExpirationTime
adminDescription: ms-Mcs-AdmPwdExpirationTime
attributeSyntax: 2.5.5.16
oMSyntax: 65
isSingleValued: TRUE
searchFlags: 0
schemaIDGUID:: mfFkv4OqzUKWs7xcJ35rdg==
showInAdvancedViewOnly: TRUE
EOF
  fi
  # mayContain 必须在属性对象提交之后另起一个事务，否则同一事务里架构还看不到新属性。
  ldbmodify -H "$LDB" >/dev/null <<EOF
dn: CN=Computer,$SCHEMA
changetype: modify
add: mayContain
mayContain: ms-Mcs-AdmPwd
mayContain: ms-Mcs-AdmPwdExpirationTime
EOF
  restore_smbconf
  trap - EXIT
fi

# ---------------------------------------------------------------- 2. 大 OU：5000 个 contact
if ! have "OU=P2Bulk,$BASEDN"; then
  step "灌入 OU=P2Bulk（5000 个对象）"
  ou P2Bulk "$BASEDN"
  awk -v b="$BASEDN" 'BEGIN{for(i=0;i<5000;i++){n=sprintf("bulk%05d",i);
    printf "dn: CN=%s,OU=P2Bulk,%s\nobjectClass: top\nobjectClass: person\nobjectClass: organizationalPerson\nobjectClass: contact\ncn: %s\nsn: %s\n\n",n,b,n,n}}' \
    | ldbadd -H "$LDB" --nosync >/dev/null
fi

# ---------------------------------------------------------------- 3. OU 结构与账号
# 哨兵：本段最后一个对象 p2-target3；各对象单独判断，中途失败后重跑从缺的补起。
if ! have "CN=p2-target3,OU=Delegated,$LAB"; then
  step "建 OU=P2Lab 结构与测试账号"
  ou P2Lab "$BASEDN"
  for o in Accounts Groups Computers Delegated Secrets Policy; do ou "$o" "$LAB"; done
  # p2-helpdesk：只被委派了 OU=Delegated 下用户的「重置口令 + 改 description 等」，其余一概没有写权限。
  # p2-limited：普通域用户，没有任何委派——「权限不足」场景的基线。
  # p2-secret-reader：对 OU=Secrets 有 CONTROL_ACCESS，能读机密属性（LAPS/BitLocker）；对别处没有写权限。
  # p2-nested：嵌套组最深一层的成员。
  for u in p2-helpdesk p2-limited p2-secret-reader p2-nested; do
    have "CN=$u,OU=Accounts,$LAB" || st user create "$u" "$PASS" --userou="OU=Accounts,OU=P2Lab" --description="Phase 2 靶场测试账号"
  done
  # 被委派的目标用户：没有口令（PASSWD_NOTREQD 启用），测试里会重置它们。
  for i in 1 2 3; do
    have "CN=p2-target$i,OU=Delegated,$LAB" || ldbadd -H "$LDB" >/dev/null <<EOF
dn: CN=p2-target$i,OU=Delegated,$LAB
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: user
sAMAccountName: p2-target$i
userAccountControl: 544
description: 委派测试目标 $i
EOF
  done
fi

# ---------------------------------------------------------------- 4. 组：嵌套、成环、大成员
# 哨兵：大组的最后一个成员（member 写入是单个事务，要么全有要么全无）。
if ! ldbsearch -H "$LDB" -s base -b "CN=P2-BigGroup,OU=Groups,$LAB" member 2>/dev/null | grep -q "^member: CN=bulk01599,"; then
  step "建嵌套组/成环组/大成员组"
  for g in P2-Nest-L1 P2-Nest-L2 P2-Nest-L3 P2-Nest-L4 P2-Cycle-A P2-Cycle-B P2-BigGroup; do
    have "CN=$g,OU=Groups,$LAB" || st group add "$g" --groupou="OU=Groups,OU=P2Lab" --description="Phase 2 靶场测试组"
  done
  # L1 ⊃ L2 ⊃ L3 ⊃ L4 ⊃ p2-nested（memberOf 带嵌套时 p2-nested 属于全部四层）
  addmem P2-Nest-L1 P2-Nest-L2
  addmem P2-Nest-L2 P2-Nest-L3
  addmem P2-Nest-L3 P2-Nest-L4
  addmem P2-Nest-L4 p2-nested
  # A ⊃ B ⊃ A：IN_CHAIN 展开必须能终止
  addmem P2-Cycle-A P2-Cycle-B
  addmem P2-Cycle-B P2-Cycle-A
  # 大成员组：1600 个 contact（Samba 对默认请求不分段，一次返回全部；Windows 才会按 1500 分段）。
  {
    echo "dn: CN=P2-BigGroup,OU=Groups,$LAB"
    echo "changetype: modify"
    echo "add: member"
    for i in $(seq 0 1599); do printf 'member: CN=bulk%05d,OU=P2Bulk,%s\n' "$i" "$BASEDN"; done
  } | ldbmodify -H "$LDB" >/dev/null
fi

# ---------------------------------------------------------------- 4b. 超大成员组：6000 个成员（#86 导出完整性）
# 5000 个取自 OU=P2Bulk（不增加 P2Bulk 的个数，分页测试依赖它）+ 1000 个取自 OU=P2HugeMembers。
# 哨兵：最后一个成员 CN=huge00999。先取到变量里再判断，避免 ldbsearch | grep -q 在 pipefail 下因 SIGPIPE 误判。
huge_members="$(ldbsearch -H "$LDB" -s base -b "CN=P2-HugeGroup,OU=Groups,$LAB" member 2>/dev/null || true)"
case "$huge_members" in
  *"member: CN=huge00999,"*) ;;
  *)
    step "建超大成员组 P2-HugeGroup（6000 个成员）"
    if ! have "CN=huge00999,OU=P2HugeMembers,$LAB"; then
      ou P2HugeMembers "$LAB"
      awk -v b="$LAB" 'BEGIN{for(i=0;i<1000;i++){n=sprintf("huge%05d",i);
        printf "dn: CN=%s,OU=P2HugeMembers,%s\nobjectClass: top\nobjectClass: person\nobjectClass: organizationalPerson\nobjectClass: contact\ncn: %s\nsn: %s\n\n",n,b,n,n}}' \
        | ldbadd -H "$LDB" --nosync >/dev/null
    fi
    have "CN=P2-HugeGroup,OU=Groups,$LAB" || st group add "P2-HugeGroup" --groupou="OU=Groups,OU=P2Lab" --description="Phase 2 靶场测试组（6000 个成员）"
    {
      echo "dn: CN=P2-HugeGroup,OU=Groups,$LAB"
      echo "changetype: modify"
      echo "add: member"
      for i in $(seq 0 4999); do printf 'member: CN=bulk%05d,OU=P2Bulk,%s\n' "$i" "$BASEDN"; done
      for i in $(seq 0 999); do printf 'member: CN=huge%05d,OU=P2HugeMembers,%s\n' "$i" "$LAB"; done
    } | ldbmodify -H "$LDB" >/dev/null
    ;;
esac

# ---------------------------------------------------------------- 5. 计算机（不同 OS 属性）
if ! have "CN=P2-DISABLED,OU=Computers,$LAB"; then   # 哨兵：本段最后一个对象
  step "建计算机对象"
  # 名称|操作系统|版本|UAC|描述
  while IFS='|' read -r name os ver uac desc; do
    have "CN=$name,OU=Computers,$LAB" && continue
    {
      echo "dn: CN=$name,OU=Computers,$LAB"
      echo "objectClass: top"; echo "objectClass: person"; echo "objectClass: organizationalPerson"
      echo "objectClass: user"; echo "objectClass: computer"
      echo "sAMAccountName: $name\$"
      echo "userAccountControl: $uac"
      echo "dNSHostName: $(echo "$name" | tr 'A-Z' 'a-z').lab.touchad.test"
      echo "servicePrincipalName: HOST/$name"
      echo "description: $desc"
      if [ -n "$os" ]; then echo "operatingSystem: $os"; echo "operatingSystemVersion: $ver"; fi
    } | ldbadd -H "$LDB" >/dev/null
  done <<'EOF'
P2-WIN10|Windows 10 Enterprise|10.0 (19045)|4096|Windows 10 工作站
P2-WIN11|Windows 11 Enterprise|10.0 (22631)|4096|Windows 11 工作站
P2-SRV2012|Windows Server 2012 R2 Standard|6.3 (9600)|4096|过期系统的成员服务器
P2-SRV2019|Windows Server 2019 Standard|10.0 (17763)|4096|成员服务器
P2-SRV2022|Windows Server 2022 Datacenter|10.0 (20348)|4096|成员服务器
P2-LINUX|Ubuntu|24.04 LTS|4096|加入域的 Linux 主机
P2-MAC|macOS|14.5|4096|加入域的 Mac
P2-NOOS|||4096|从未登记操作系统（预建账户，尚未加域）
P2-DISABLED|Windows 10 Enterprise|10.0 (19044)|4098|已禁用的计算机账户
EOF
fi

# ---------------------------------------------------------------- 6. 敏感属性：带值的 LAPS 与 BitLocker
# 哨兵：本段最后一个对象（BitLocker 恢复信息子对象）。
FVE_DN="CN=2026-01-15T08:30:00-08:00{6F1E3A52-8B1D-4C7A-9E10-5B2D7C4A9001},CN=P2-BITLOCK01,OU=Secrets,$LAB"
if ! have "$FVE_DN"; then
  step "写入带值的敏感属性（LAPS / BitLocker）"
  for n in P2-LAPS01 P2-BITLOCK01; do
    have "CN=$n,OU=Secrets,$LAB" || ldbadd -H "$LDB" >/dev/null <<EOF
dn: CN=$n,OU=Secrets,$LAB
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: user
objectClass: computer
sAMAccountName: $n\$
userAccountControl: 4096
dNSHostName: $(echo "$n" | tr 'A-Z' 'a-z').lab.touchad.test
operatingSystem: Windows 11 Enterprise
operatingSystemVersion: 10.0 (22631)
EOF
  done
  # LAPS：口令明文存在 ms-Mcs-AdmPwd；到期时间（FILETIME）不是秘密。
  ldbsearch -H "$LDB" -s base -b "CN=P2-LAPS01,OU=Secrets,$LAB" ms-Mcs-AdmPwd 2>/dev/null | grep -q '^ms-Mcs-AdmPwd:' || ldbmodify -H "$LDB" >/dev/null <<EOF
dn: CN=P2-LAPS01,OU=Secrets,$LAB
changetype: modify
add: ms-Mcs-AdmPwd
ms-Mcs-AdmPwd: P2Laps-Secret-7f3a91
-
add: ms-Mcs-AdmPwdExpirationTime
ms-Mcs-AdmPwdExpirationTime: 134000000000000000
EOF
  # BitLocker：计算机下的 msFVE-RecoveryInformation 子对象，msFVE-RecoveryPassword 带机密位。
  ldbadd -H "$LDB" >/dev/null <<EOF
dn: $FVE_DN
objectClass: top
objectClass: msFVE-RecoveryInformation
msFVE-RecoveryGuid:: UjoebQ0WekyeEFstfEqQAQ==
msFVE-RecoveryPassword: 111111-222222-333333-444444-555555-666666-777777-888888
EOF
fi

# ---------------------------------------------------------------- 7. GPO（直接写目录对象；samba-tool gpo create 在容器里依赖 CLDAP finddc，跑不起来）
GPO_A="{7A1B2C3D-0022-4A22-9A22-0000000000B1}"
GPO_B="{7A1B2C3D-0022-4A22-9A22-0000000000B2}"
POL="CN=Policies,CN=System,$BASEDN"
# 哨兵：本段最后一步（OU=Policy 的 gPLink 已写入）。
if ! ldbsearch -H "$LDB" -s base -b "OU=Policy,$LAB" gPLink 2>/dev/null | tr -d "\n " | grep -q "$GPO_B"; then
  step "建 GPO 并链接到 OU=Policy"
  mkgpo() { # id 名称 flags 版本
    have "CN=$1,$POL" || ldbadd -H "$LDB" >/dev/null <<EOF
dn: CN=$1,$POL
objectClass: top
objectClass: container
objectClass: groupPolicyContainer
displayName: $2
flags: $3
versionNumber: $4
gPCFunctionalityVersion: 2
gPCFileSysPath: \\\\lab.touchad.test\\sysvol\\lab.touchad.test\\Policies\\$1

dn: CN=Machine,CN=$1,$POL
objectClass: top
objectClass: container

dn: CN=User,CN=$1,$POL
objectClass: top
objectClass: container
EOF
  }
  mkgpo "$GPO_A" "P2 Baseline Policy" 0 196612      # 用户版本 3 / 计算机版本 4，全部启用
  mkgpo "$GPO_B" "P2 Disabled Policy" 3 65537       # 用户与计算机配置都禁用
  ldbmodify -H "$LDB" >/dev/null <<EOF
dn: OU=Policy,$LAB
changetype: modify
replace: gPLink
gPLink: [LDAP://CN=$GPO_A,$POL;2][LDAP://CN=$GPO_B,$POL;1]
-
replace: gPOptions
gPOptions: 0
EOF
fi

# ---------------------------------------------------------------- 8. 委派与机密读取权限（ACL）
# 重新跑时 dsacl set 会重复追加相同的 ACE，所以两块各用「对应账号的 ACE 是否已在」来判断（中途失败后只补缺的那块）。
HELPDESK_SID="$(sid_of p2-helpdesk)"
READER_SID="$(sid_of p2-secret-reader)"
if ! samba-tool dsacl get --objectdn="OU=Delegated,$LAB" 2>/dev/null | grep -q "$HELPDESK_SID"; then
  step "设置委派与 CONTROL_ACCESS"
  USER_CLASS=bf967aba-0de6-11d0-a285-00aa003049e2
  RESET_PWD=00299570-246d-11d0-a768-00aa006e0529
  # 重置口令（扩展权限）+ 读写 description / telephoneNumber / pwdLastSet / lockoutTime，仅作用于子用户对象。
  samba-tool dsacl set --objectdn="OU=Delegated,$LAB" --sddl="(OA;CI;CR;$RESET_PWD;$USER_CLASS;$HELPDESK_SID)" >/dev/null
  for guid in bf967950-0de6-11d0-a285-00aa003049e2 bf967a49-0de6-11d0-a285-00aa003049e2 bf967a0a-0de6-11d0-a285-00aa003049e2 28630ebf-41d5-11d1-a9c1-0000f80367c1; do
    samba-tool dsacl set --objectdn="OU=Delegated,$LAB" --sddl="(OA;CI;RPWP;$guid;$USER_CLASS;$HELPDESK_SID)" >/dev/null
  done
fi
if ! samba-tool dsacl get --objectdn="OU=Secrets,$LAB" 2>/dev/null | grep -q "$READER_SID"; then
  step "设置机密属性读取权限"
  # 机密属性：读属性 + CONTROL_ACCESS（带机密位的属性要同时有 CONTROL_ACCESS；msFVE 子对象的默认 ACL 不给普通用户读权限，所以显式授予 RP）。
  samba-tool dsacl set --objectdn="OU=Secrets,$LAB" --sddl="(A;CI;RPCR;;;$READER_SID)" >/dev/null
fi

step "完成"
