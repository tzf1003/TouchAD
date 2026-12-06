#!/usr/bin/env bash
# winlab.sh down / w10 down 的归属检查与清理边界测试（假 virsh、假 id，不碰真实 libvirt、虚拟机与本机实验环境，CI 里也能跑）。
#
# 每个场景检查两类结果：
#   - 该拒绝的必须拒绝：非零退出、不发出任何破坏性 virsh 调用、实验目录与边界外的文件原样不动；
#   - 该清理的只清理本实验目录建的虚拟机与网络；光盘（device=cdrom）与边界外的文件不受影响。
# WINLAB_SCRIPT=<路径> 可指定要测的 winlab.sh（默认是仓库里的那份）。临时文件放在 $HOME/.cache 下（/tmp 是 tmpfs），退出时整体删除。
set -euo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
SCRIPT=$(realpath -- "${WINLAB_SCRIPT:-$HERE/../winlab.sh}")
REAL_ID=$(command -v id)

mkdir -p -- "$HOME/.cache"
T=$(mktemp -d "$HOME/.cache/winlab-down-test.XXXXXX")
trap 'rm -rf -- "$T"' EXIT
BIN=$T/bin
MOCK_DIR=$T/mock       # 假 libvirt 的状态：虚拟机磁盘夹具、网络 XML（不在快照范围内）
MOCK_LOG=$T/calls.log  # 破坏性调用与未预料的调用记录，每次运行前清空
OUT=$T/out             # 每次运行的 stdout+stderr
S=$T/state             # 快照范围：实验目录，以及用来验证「不得碰到」的边界外文件
LAB=$S/lab             # WINLAB_HOME
mkdir -p -- "$BIN"

cat >"$BIN/virsh" <<'MOCK'
#!/usr/bin/env bash
# 假 virsh：状态来自 $MOCK_DIR；破坏性调用记入 $MOCK_LOG；未预料的子命令记为 UNEXPECTED 并失败。
[ "${1:-}" = -c ] && shift 2
if [ "${MOCK_DOWN:-0}" = 1 ]; then echo "error: failed to connect to the hypervisor" >&2; exit 1; fi
cmd=${1:-}; shift || true
case $cmd in
  list)
    if [ "${MOCK_LIST_FAIL:-0}" = 1 ]; then echo "error: failed to connect to the hypervisor" >&2; exit 1; fi
    for f in "$MOCK_DIR"/dom.*; do [ -f "$f" ] && printf '%s\n' "${f##*/dom.}"; done
    exit 0;;
  dominfo)
    [ -f "$MOCK_DIR/dom.$1" ] || exit 1
    echo "Name: $1"; exit 0;;
  domblklist)
    vm=$1; shift
    if [ ! -f "$MOCK_DIR/dom.$vm" ] || [ "${MOCK_BLKFAIL:-0}" = 1 ]; then echo "error: failed to get domain '$vm'" >&2; exit 1; fi
    details=0; for a in "$@"; do [ "$a" = --details ] && details=1; done
    if [ "$details" = 1 ]; then printf ' Type       Device     Target     Source\n'; else printf ' Target     Source\n'; fi
    printf '%s\n' '----------------------------------------------------------'
    while read -r type dev tgt src; do
      if [ "$details" = 1 ]; then printf ' %-10s %-10s %-10s %s\n' "$type" "$dev" "$tgt" "$src"
      else printf ' %-10s %s\n' "$tgt" "$src"; fi
    done <"$MOCK_DIR/dom.$vm"
    exit 0;;
  net-list)
    if [ "${MOCK_NETLIST_FAIL:-0}" = 1 ]; then echo "error: failed to connect to the hypervisor" >&2; exit 1; fi
    [ -f "$MOCK_DIR/net" ] && echo touchad-winlab
    exit 0;;
  net-info)
    [ -f "$MOCK_DIR/net" ] || { echo "error: failed to get network 'touchad-winlab'" >&2; exit 1; }
    printf 'Name:           touchad-winlab\nActive:         yes\nPersistent:     yes\n'; exit 0;;
  net-dumpxml)
    if [ "${MOCK_NETXML_FAIL:-0}" = 1 ] || [ ! -f "$MOCK_DIR/net" ]; then exit 1; fi
    cat "$MOCK_DIR/net"; exit 0;;
  destroy|net-destroy)
    echo "$cmd $*" >>"$MOCK_LOG"; exit 0;;
  undefine)
    echo "$cmd $*" >>"$MOCK_LOG"
    if [ "${MOCK_UNDEF_FAIL:-0}" = 1 ]; then echo "error: cannot undefine domain '$1'" >&2; exit 1; fi
    rm -f -- "$MOCK_DIR/dom.$1"; exit 0;;
  net-undefine)
    echo "$cmd $*" >>"$MOCK_LOG"
    if [ "${MOCK_NETUNDEF_FAIL:-0}" = 1 ]; then echo "error: cannot undefine network" >&2; exit 1; fi
    rm -f -- "$MOCK_DIR/net"; exit 0;;
  *)
    echo "UNEXPECTED $cmd $*" >>"$MOCK_LOG"; exit 3;;
esac
MOCK
cat >"$BIN/id" <<'MOCK'
#!/usr/bin/env bash
if [ "${MOCK_ROOT:-0}" = 1 ] && [ "${1:-}" = -u ]; then echo 0; exit 0; fi
exec "$REAL_ID" "$@"
MOCK
chmod +x "$BIN/virsh" "$BIN/id"

dom() { # dom 虚拟机 [类型 设备 目标 源路径]...：写入一台虚拟机的磁盘夹具（与 domblklist 的输出对应）
  local vm=$1; shift
  : >"$MOCK_DIR/dom.$vm"
  while [ "$#" -ge 4 ]; do printf '%s %s %s %s\n' "$1" "$2" "$3" "$4" >>"$MOCK_DIR/dom.$vm"; shift 4; done
}
std_doms() { # 磁盘目录：三台虚拟机各一块 device=disk
  dom winlab-dc  file disk sda "$1/winlab-dc.qcow2"
  dom winlab-ws  file disk sda "$1/winlab-ws.qcow2"
  dom winlab-w10 file disk sda "$1/winlab-w10.qcow2"
}
net_xml() { # 桥名 网关 [<ip> 内的 XML] [网络级 XML]：写入假网络的 dumpxml 输出
  printf "<network>\n  <name>touchad-winlab</name>\n  <bridge name='%s' stp='on'/>\n  <ip address='%s' netmask='255.255.255.0'>%s</ip>\n  %s\n</network>\n" \
    "$1" "$2" "${3:-}" "${4:-}" >"$MOCK_DIR/net"
}
reset_lab() { # 重建实验目录（标记、磁盘、口令、日志、ISO 缓存）与假 libvirt 夹具：三台虚拟机与隔离网络都在实验目录里
  rm -rf -- "$S" "$MOCK_DIR"
  mkdir -p -- "$LAB"/{disks,secrets,cfg/w10,logs,out,iso} "$S/elsewhere" "$S/outside" "$MOCK_DIR"
  printf 'winlab\n' >"$LAB/.touchad-winlab"
  for f in disks/winlab-dc.qcow2 disks/winlab-ws.qcow2 disks/winlab-w10.qcow2 secrets/creds.env secrets/id_ed25519 \
           cfg/dc.iso cfg/w10.iso cfg/w10/unattend.xml logs/winlab-dc.serial.log logs/winlab-w10.serial.log out/w10-final.png iso/win.iso; do
    printf '%s\n' "$f" >"$LAB/$f"
  done
  std_doms "$LAB/disks"
  net_xml virbr-winlab 192.168.77.1
}
snap() { # 快照范围内每个条目的路径、类型、符号链接目标与文件内容哈希
  (cd -- "$S" && find . -printf '%p\t%y\t%l\n' | LC_ALL=C sort && find . -type f -exec sha256sum {} + | LC_ALL=C sort)
}
undef()    { grep -qE "^undefine $1( |\$)" "$MOCK_LOG"; }
netundef() { grep -q '^net-undefine touchad-winlab' "$MOCK_LOG"; }
netcalls() { grep -c '^net-' "$MOCK_LOG" || true; }

run() { # [VAR=值...] -- 子命令...：以 WINLAB_HOME=$LAB 运行一次 winlab.sh（后面的 VAR 覆盖默认值）。结果：RC、CALLS（破坏性调用数）、UNEXP、OUT
  local envs=(WINLAB_HOME="$LAB")
  while [ "$#" -gt 0 ] && [ "$1" != -- ]; do envs+=("$1"); shift; done
  [ "$#" -eq 0 ] || shift
  : >"$MOCK_LOG"
  set +e
  env -i PATH="$BIN:$PATH" HOME="$HOME" REAL_ID="$REAL_ID" MOCK_DIR="$MOCK_DIR" MOCK_LOG="$MOCK_LOG" \
    "${envs[@]}" bash "$SCRIPT" "$@" >"$OUT" 2>&1
  RC=$?
  set -e
  CALLS=$(grep -cE '^(destroy|undefine|net-destroy|net-undefine) ' "$MOCK_LOG" || true)
  UNEXP=$(grep -c '^UNEXPECTED' "$MOCK_LOG" || true)
}

PASS=0; FAIL=0
begin()  { CASE=$1; MISS=(); }
chk()    { local label=$1; shift; "$@" || MISS+=("$label"); }
finish() {
  if [ "${#MISS[@]}" -eq 0 ]; then
    PASS=$((PASS + 1)); printf '  ok    %s\n' "$CASE"
  else
    FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$CASE"
    printf '        未满足：%s\n' "${MISS[@]}"
    sed 's/^/        | /' "$OUT" | tail -n 6
  fi
}
refused() { # 描述 期望的报错片段 [VAR=值...] -- 子命令...：必须拒绝——非零退出、不发出破坏性调用、快照不变、报出期望的错误
  local desc=$1 want=$2 before; shift 2
  begin "$desc"; before=$(snap); run "$@"
  chk "非零退出" [ "$RC" -ne 0 ]
  chk "未发出破坏性 virsh 调用" [ "$CALLS" -eq 0 ]
  chk "没有未预料的 virsh 调用" [ "$UNEXP" -eq 0 ]
  chk "实验目录与边界外的文件原样不动" [ "$before" = "$(snap)" ]
  chk "报错含「$want」" grep -qF -- "$want" "$OUT"
  finish
}
aborted() { # 描述 期望的报错片段 [VAR=值...] -- 子命令...：报错退出且快照不变（允许已发出的取消定义调用）
  local desc=$1 want=$2 before; shift 2
  begin "$desc"; before=$(snap); run "$@"
  chk "非零退出" [ "$RC" -ne 0 ]
  chk "没有未预料的 virsh 调用" [ "$UNEXP" -eq 0 ]
  chk "磁盘、口令、日志原样保留" [ "$before" = "$(snap)" ]
  chk "报错含「$want」" grep -qF -- "$want" "$OUT"
  finish
}
netcase() { # 描述 destroy|keep [桥名 网关 [<ip> 内 XML [网络级 XML]]]：三台虚拟机都在实验目录里；不给网络参数 = 网络不存在
  local desc=$1 want=$2; shift 2
  reset_lab
  if [ "$#" -gt 0 ]; then net_xml "$@"; else rm -f -- "$MOCK_DIR/net"; fi
  begin "$desc"; run -- down
  chk "退出码 0" [ "$RC" -eq 0 ]
  if [ "$want" = destroy ]; then chk "销毁隔离网络（net-destroy + net-undefine）" netundef
  else chk "网络不动" [ "$(netcalls)" -eq 0 ]; fi
  finish
}

echo "== 该拒绝的情形：非零退出，不发出破坏性调用，实验目录与边界外的文件原样不动"
reset_lab
refused "WINLAB_HOME 目录不存在（down）" "没有 winlab 标记文件" WINLAB_HOME="$S/nope" -- down
reset_lab; mkdir -p -- "$S/unmarked/disks"; printf 'keep\n' >"$S/unmarked/disks/keep.qcow2"
refused "目录已有内容但没有标记（down）" "没有 winlab 标记文件" WINLAB_HOME="$S/unmarked" -- down
reset_lab
refused "WINLAB_HOME 被显式设成空串（down）" "被显式设成了空串" WINLAB_HOME= -- down
reset_lab
refused "以 root 运行（down）" "不要以 root" MOCK_ROOT=1 -- down
reset_lab
refused "WINLAB_HOME 目录不存在（w10 down）" "没有 winlab 标记文件" WINLAB_HOME="$S/nope" -- w10 down

reset_lab; dom winlab-ws file disk sda "$S/elsewhere/winlab-ws.qcow2"
refused "成员机磁盘在实验目录之外（down）" "磁盘不在" -- down
reset_lab; dom winlab-w10 file disk sda "$S/elsewhere/winlab-w10.qcow2"
refused "W10 磁盘在实验目录之外（w10 down）" "磁盘不在" -- w10 down
reset_lab; dom winlab-ws file disk sda "$LAB/disks/../../elsewhere/winlab-ws.qcow2"
refused "磁盘路径用 .. 逃出实验目录（只有成员机逃逸；域控与 W10 合规，也不得先销毁）" "磁盘不在" -- down
reset_lab; printf 'x\n' >"$S/outside/ws.qcow2"; rm -f -- "$LAB/disks/winlab-ws.qcow2"; ln -s -- "$S/outside/ws.qcow2" "$LAB/disks/winlab-ws.qcow2"
refused "磁盘文件是指向实验目录外的符号链接（down）" "磁盘不在" -- down
reset_lab; dom winlab-ws file disk sda "$LAB/logs/winlab-ws.qcow2"
refused "磁盘不在 disks/ 下（只在实验目录其他位置）：不算本实验目录的（down）" "磁盘不在" -- down
reset_lab; dom winlab-ws file disk sda "$LAB/disks/winlab-ws.qcow2" file disk sdb "$S/elsewhere/extra.qcow2"
refused "同一台虚拟机另有一块磁盘在实验目录之外：不算本实验目录的（down）" "磁盘不在" -- down

reset_lab; mv -- "$LAB/disks" "$S/outside/disks"; ln -s -- "$S/outside/disks" "$LAB/disks"
refused "磁盘目录是指向实验目录外的符号链接（down）" "实际位于实验目录" -- down
reset_lab; mv -- "$LAB/disks" "$S/outside/disks"; ln -s -- "$S/outside/disks" "$LAB/disks"
refused "磁盘目录是指向实验目录外的符号链接（w10 down）" "实际位于实验目录" -- w10 down
reset_lab; mv -- "$LAB/secrets" "$S/outside/secrets"; ln -s -- "$S/outside/secrets" "$LAB/secrets"
refused "口令目录是指向实验目录外的符号链接（down）" "实际位于实验目录" -- down
reset_lab; mv -- "$LAB/iso" "$S/outside/iso"; ln -s -- "$S/outside/iso" "$LAB/iso"
refused "--purge 时 ISO 缓存目录是指向实验目录外的符号链接" "实际位于实验目录" -- down --purge
reset_lab; mv -- "$LAB/cfg" "$S/outside/cfg"; ln -s -- "$S/outside/cfg" "$LAB/cfg"
refused "配置目录是指向实验目录外的符号链接（w10 down）：不得经由链接删到外面" "实际位于实验目录" -- w10 down
reset_lab; mv -- "$LAB/logs" "$S/outside/logs"; ln -s -- "$S/outside/logs" "$LAB/logs"
refused "日志目录是指向实验目录外的符号链接（w10 down）：不得经由链接删到外面" "实际位于实验目录" -- w10 down

reset_lab
refused "libvirt 不可达（down）：报错退出，什么都不删" "连不上 libvirt" MOCK_DOWN=1 -- down
reset_lab
refused "libvirt 不可达（w10 down）：报错退出，什么都不删" "连不上 libvirt" MOCK_DOWN=1 -- w10 down
reset_lab
refused "虚拟机列表读不到、其余命令正常（down）：报错退出，什么都不删" "连不上 libvirt" MOCK_LIST_FAIL=1 -- down
reset_lab
refused "虚拟机列表读不到、其余命令正常（w10 down）：报错退出，什么都不删" "连不上 libvirt" MOCK_LIST_FAIL=1 -- w10 down
reset_lab
refused "读不出磁盘列表（down）" "读不出磁盘列表" MOCK_BLKFAIL=1 -- down
reset_lab
refused "读不出磁盘列表（w10 down）" "读不出磁盘列表" MOCK_BLKFAIL=1 -- w10 down
reset_lab
aborted "取消定义虚拟机失败：报错退出，磁盘与口令原样保留" "没能取消定义" MOCK_UNDEF_FAIL=1 -- down
reset_lab
aborted "取消定义网络失败：报错退出，磁盘与口令原样保留" "没能取消定义网络" MOCK_NETUNDEF_FAIL=1 -- down

echo "== 网络归属：只销毁本脚本建的隔离网络（网桥与网关相符，且无 forward/dhcp）"
netcase "网络是本脚本建的（网桥与网关相符，无 forward/dhcp）：销毁" destroy virbr-winlab 192.168.77.1
netcase "网络带 NAT forward：不动" keep virbr-winlab 192.168.77.1 "" "<forward mode='nat'/>"
netcase "网络带 dhcp：不动" keep virbr-winlab 192.168.77.1 "<dhcp><range start='192.168.77.100' end='192.168.77.120'/></dhcp>"
netcase "网桥名不符：不动" keep virbr-other 192.168.77.1
netcase "网关不符：不动" keep virbr-winlab 10.9.8.1
netcase "网络不存在：照常清理其余部分" keep
reset_lab
refused "网络配置读不出（down）：报错退出，什么都不删" "读不出网络" MOCK_NETXML_FAIL=1 -- down
reset_lab
refused "网络列表读不到（down）：报错退出，什么都不删" "读不到 libvirt 的网络列表" MOCK_NETLIST_FAIL=1 -- down

echo "== 该清理的情形：只清理本实验目录的虚拟机与网络；光盘与边界外的文件不动"
reset_lab; printf 'keep\n' >"$S/outside/keep.txt"; ln -s -- "$S/outside/keep.txt" "$LAB/logs/leftover-link"
begin "三台都属于本实验目录：全部取消定义，删除磁盘、口令、日志、配置与密钥；保留 ISO 缓存与标记文件"
run -- down
chk "退出码 0" [ "$RC" -eq 0 ]
chk "取消定义 winlab-dc" undef winlab-dc
chk "取消定义 winlab-ws" undef winlab-ws
chk "取消定义 winlab-w10" undef winlab-w10
chk "销毁隔离网络" netundef
chk "磁盘目录已删除" [ ! -e "$LAB/disks" ]
chk "口令目录已删除" [ ! -e "$LAB/secrets" ]
chk "配置目录已删除" [ ! -e "$LAB/cfg" ]
chk "日志目录已删除（含指向外部的残留符号链接）" [ ! -e "$LAB/logs" ]
chk "残留符号链接指向的外部文件保留" [ -f "$S/outside/keep.txt" ]
chk "ISO 缓存保留（没有 --purge）" [ -f "$LAB/iso/win.iso" ]
chk "标记文件保留（重跑 down 幂等）" [ -f "$LAB/.touchad-winlab" ]
finish

reset_lab; printf 'iso\n' >"$S/elsewhere/server.iso"; ln -s -- "$S/elsewhere/server.iso" "$LAB/iso/server.iso"
dom winlab-dc file disk sda "$LAB/disks/winlab-dc.qcow2" file cdrom sdb "$LAB/iso/server.iso" file cdrom sdc "$LAB/cfg/dc.iso"
begin "域控挂着外部安装光盘（device=cdrom，路径指向实验目录之外）：仍按 device=disk 核对并完成清理"
run -- down
chk "退出码 0" [ "$RC" -eq 0 ]
chk "取消定义域控" undef winlab-dc
chk "磁盘目录已删除" [ ! -e "$LAB/disks" ]
chk "外部光盘文件保留（没有 --purge）" [ -f "$S/elsewhere/server.iso" ]
finish

reset_lab; printf 'iso\n' >"$S/elsewhere/server.iso"; ln -s -- "$S/elsewhere/server.iso" "$LAB/iso/server.iso"
dom winlab-dc file disk sda "$LAB/disks/winlab-dc.qcow2" file cdrom sdb "$LAB/iso/server.iso"
begin "down --purge：删除 ISO 缓存目录，但不跟随符号链接删到外部文件"
run -- down --purge
chk "退出码 0" [ "$RC" -eq 0 ]
chk "ISO 缓存目录已删除" [ ! -e "$LAB/iso" ]
chk "外部光盘文件保留" [ -f "$S/elsewhere/server.iso" ]
finish

reset_lab; rm -f -- "$MOCK_DIR/dom.winlab-w10"
begin "W10 已不存在：只销毁存在的两台，磁盘照常清理"
run -- down
chk "退出码 0" [ "$RC" -eq 0 ]
chk "不对不存在的 W10 发出取消定义" [ "$(grep -c '^undefine winlab-w10' "$MOCK_LOG" || true)" -eq 0 ]
chk "取消定义 winlab-dc" undef winlab-dc
chk "取消定义 winlab-ws" undef winlab-ws
chk "磁盘目录已删除" [ ! -e "$LAB/disks" ]
finish

reset_lab
begin "w10 down：只销毁 W10 及其磁盘、配置与日志；域控与成员机的数据和网络不动"
run -- w10 down
chk "退出码 0" [ "$RC" -eq 0 ]
chk "取消定义 winlab-w10" undef winlab-w10
chk "不取消定义域控与成员机" [ "$(grep -cE '^undefine winlab-(dc|ws) ' "$MOCK_LOG" || true)" -eq 0 ]
chk "不动网络" [ "$(netcalls)" -eq 0 ]
chk "W10 磁盘已删除" [ ! -e "$LAB/disks/winlab-w10.qcow2" ]
chk "域控磁盘保留" [ -f "$LAB/disks/winlab-dc.qcow2" ]
chk "W10 配置目录已删除" [ ! -e "$LAB/cfg/w10" ]
chk "W10 配置 ISO 已删除" [ ! -e "$LAB/cfg/w10.iso" ]
chk "W10 日志已删除" [ ! -e "$LAB/logs/winlab-w10.serial.log" ]
chk "域控日志保留" [ -f "$LAB/logs/winlab-dc.serial.log" ]
chk "口令保留" [ -f "$LAB/secrets/creds.env" ]
finish

reset_lab; rm -f -- "$MOCK_DIR/dom.winlab-w10"
begin "w10 down：W10 已不存在时仍清理它的磁盘"
run -- w10 down
chk "退出码 0" [ "$RC" -eq 0 ]
chk "W10 磁盘已删除" [ ! -e "$LAB/disks/winlab-w10.qcow2" ]
chk "域控磁盘保留" [ -f "$LAB/disks/winlab-dc.qcow2" ]
finish

echo
echo "winlab down 测试：$PASS 通过，$FAIL 失败"
[ "$FAIL" -eq 0 ]
