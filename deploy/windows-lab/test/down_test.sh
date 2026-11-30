#!/usr/bin/env bash
# winlab.sh down / w10 down 的归属检查（mock 测试）：用假的 virsh 与 id，不碰真实的 libvirt、虚拟机与本机实验环境，CI 里也能跑。
# 覆盖：目录不存在、WINLAB_HOME 空串、以 root 运行、虚拟机磁盘路径不在实验目录下——都必须不销毁任何东西；另有两个正向对照。
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
WINLAB=$HERE/../winlab.sh
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
REAL_ID=$(command -v id)

mkdir -p "$T/bin" "$T/home"
cat > "$T/bin/virsh" <<'MOCK'
#!/usr/bin/env bash
# 假 virsh：把「会改动状态」的调用记到 $MOCK_LOG；查询类按 $MOCK_DIR 下的夹具回答。
[ "$1" = -c ] && shift 2
cmd=$1; shift
case $cmd in
  dominfo)    [ -e "$MOCK_DIR/dom.$1" ] || exit 1; echo "Name: $1";;
  domblklist) [ -e "$MOCK_DIR/dom.$1" ] || exit 1; printf ' Target   Source\n------------------------\n'; cat "$MOCK_DIR/dom.$1";;
  net-info)   [ -e "$MOCK_DIR/net" ] || exit 1; echo "Name: $1";;
  net-dumpxml) [ -e "$MOCK_DIR/net" ] || exit 1; cat "$MOCK_DIR/net";;
  destroy|undefine|net-destroy|net-undefine) echo "$cmd $*" >> "$MOCK_LOG";;
  *) exit 0;;
esac
MOCK
cat > "$T/bin/id" <<MOCK
#!/usr/bin/env bash
if [ "\${MOCK_ROOT:-0}" = 1 ] && [ "\${1:-}" = -u ]; then echo 0; exit 0; fi
exec "$REAL_ID" "\$@"
MOCK
chmod +x "$T/bin/virsh" "$T/bin/id"

fail=0; n=0
# run <名称> <期望：refuse|destroy> <环境变量...> -- <winlab 参数...>
run() {
  local name=$1 want=$2; shift 2
  local envs=(); while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
  n=$((n + 1)); : > "$T/log"
  env -u WINLAB_HOME "${envs[@]}" HOME="$T/home" PATH="$T/bin:$PATH" MOCK_DIR="$T/m" MOCK_LOG="$T/log" bash "$WINLAB" "$@" > "$T/out" 2>&1
  local rc=$? calls; calls=$(wc -l < "$T/log")
  if [ "$want" = refuse ]; then
    if [ "$rc" -ne 0 ] && [ "$calls" -eq 0 ]; then echo "ok   $name（rc=$rc，无 destroy/undefine）"
    else echo "FAIL $name：应拒绝（rc≠0 且无销毁调用），实际 rc=$rc，销毁调用 $calls 次："; cat "$T/log" "$T/out"; fail=1; fi
  else
    if [ "$rc" -eq 0 ] && [ "$calls" -gt 0 ]; then echo "ok   $name（rc=0，销毁调用 $calls 次）"
    else echo "FAIL $name：应成功销毁，实际 rc=$rc，调用 $calls 次："; cat "$T/log" "$T/out"; fail=1; fi
  fi
}
# 夹具：三台虚拟机 + 本脚本的隔离网络；磁盘路径由参数决定
fixture() { # <磁盘目录>
  rm -rf "$T/m"; mkdir -p "$T/m"
  local vm
  for vm in winlab-dc winlab-ws winlab-w10; do echo " vda      $1/$vm.qcow2" > "$T/m/dom.$vm"; done
  cat > "$T/m/net" <<NET
<network><name>touchad-winlab</name><bridge name='virbr-winlab' stp='off' delay='0'/><ip address='192.168.77.1' prefix='24'/></network>
NET
}

LAB=$T/lab
mkdir -p "$LAB/disks"; : > "$LAB/.touchad-winlab"
fixture "$LAB/disks"

run "目录不存在"              refuse WINLAB_HOME="$T/nonexistent" -- down
run "目录存在但没有标记"      refuse WINLAB_HOME="$T/home" -- down
run "WINLAB_HOME 空串"        refuse WINLAB_HOME= -- down
run "以 root 运行"            refuse MOCK_ROOT=1 WINLAB_HOME="$LAB" -- down
run "w10 down：目录不存在"    refuse WINLAB_HOME="$T/nonexistent" -- w10 down
fixture "$T/elsewhere"        # 虚拟机的磁盘不在实验目录下（别的环境里的同名虚拟机）
run "磁盘路径不在目录下"      refuse WINLAB_HOME="$LAB" -- down
run "w10 down：磁盘不在目录下" refuse WINLAB_HOME="$LAB" -- w10 down
[ -d "$LAB/disks" ] && [ -f "$LAB/.touchad-winlab" ] || { echo "FAIL 拒绝时实验目录被动了"; fail=1; }

# 正向对照：磁盘都在实验目录下才会销毁（证明上面的「拒绝」不是脚本本身坏了）
fixture "$LAB/disks"
run "磁盘在目录下：销毁"      destroy WINLAB_HOME="$LAB" -- down
grep -q '^net-destroy' "$T/log" && grep -q 'winlab-dc' "$T/log" || { echo "FAIL 正向对照没有销毁虚拟机与网络"; fail=1; }
[ ! -e "$LAB/disks" ] || { echo "FAIL 正向对照没有清理 disks 目录"; fail=1; }
# 同名网络不是隔离网络（带 forward）：不销毁网络
mkdir -p "$LAB/disks"; fixture "$LAB/disks"; sed -i "s|<ip |<forward mode='nat'/><ip |" "$T/m/net"
n=$((n + 1)); : > "$T/log"
env -u WINLAB_HOME WINLAB_HOME="$LAB" HOME="$T/home" PATH="$T/bin:$PATH" MOCK_DIR="$T/m" MOCK_LOG="$T/log" bash "$WINLAB" down >/dev/null 2>&1
if grep -q '^net-' "$T/log"; then echo "FAIL 带 forward 的网络被销毁了"; cat "$T/log"; fail=1; else echo "ok   带 forward 的同名网络不销毁"; fi

echo "$n 个场景，$([ $fail -eq 0 ] && echo 全部通过 || echo 有失败)"
exit $fail
