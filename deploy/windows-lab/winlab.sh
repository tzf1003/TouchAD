#!/usr/bin/env bash
# TouchAD 本机 Windows 域实验环境（#51）：Windows Server 2022 评估版 域控 + 成员机，QEMU/KVM + libvirt。
#
# 仅用于隔离实验环境。虚拟机只接入仅宿主可达的 libvirt 隔离网络（无网关、不桥接、不做 NAT），不改宿主 DNS。
# ISO、磁盘镜像、口令、SSH 密钥都在 $WINLAB_HOME（默认 ~/.local/share/touchad-winlab），不进仓库。
# 用法见 README.md；`./winlab.sh help` 列出全部命令。
set -euo pipefail
# 口令、私钥与含口令的无人值守文件一律只给属主读写；libvirt-qemu 需要读写的文件另用 ACL 精确授权（见 grant_qemu）。
umask 077

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# 不能用 root 跑：libvirt 的虚拟机按固定名字全局生效，而 root（或 sudo 丢了环境变量）下 $HOME 与 WINLAB_HOME 都会指向别处，
# 脚本会对着错的目录操作；需要 libvirt 组权限请「加组后重新登录」，而不是 sudo。setup-host 需要 sudo 的几步脚本自己调用。
if [ "$(id -u)" -eq 0 ]; then
  printf '\033[1;31m[winlab] 错误：\033[0m 不要以 root（或 sudo）运行 winlab.sh：用普通用户直接运行（该用户需在 libvirt 组，见 ./winlab.sh setup-host）；需要 sudo 的步骤脚本会自己调用。\n' >&2
  exit 1
fi
# 显式设成空串多半是脚本/包装器出了错（如 sudo 丢变量后的拼接）：报错，不悄悄回落到默认目录。
if [ "${WINLAB_HOME+set}" = set ] && [ -z "$WINLAB_HOME" ]; then
  printf '\033[1;31m[winlab] 错误：\033[0m WINLAB_HOME 被显式设成了空串；要用默认目录请 unset WINLAB_HOME。\n' >&2
  exit 1
fi
WINLAB_HOME=${WINLAB_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/touchad-winlab}
URI=${WINLAB_LIBVIRT_URI:-qemu:///system}

# ---- 拓扑（改动需同步 README 与 winlab 集成测试的环境变量） -------------------------------------
NET_NAME=touchad-winlab
NET_BRIDGE=virbr-winlab
NET_GW=192.168.77.1         # 宿主在隔离网络里的地址；虚拟机的默认网关为空
NET_PREFIX=24
DOMAIN=win.touchad.test
REALM=WIN.TOUCHAD.TEST
NETBIOS=WINLAB
BASE_DN=DC=win,DC=touchad,DC=test
DC_VM=winlab-dc;     DC_HOST=WLDC1; DC_IP=192.168.77.10
MEMBER_VM=winlab-ws; MEMBER_HOST=WLWS1; MEMBER_IP=192.168.77.20
DC_MEM_MB=${WINLAB_DC_MEM_MB:-2048}
MEMBER_MEM_MB=${WINLAB_MEMBER_MEM_MB:-1536}
VM_CPUS=${WINLAB_VCPUS:-2}
DISK_GB=${WINLAB_DISK_GB:-40}
MEM_CAP_MB=4096             # 两台虚拟机合计内存上限（宿主 13 GB，其余留给开发机自己）
SNAPSHOT=clean

# ---- 评估版 ISO 与 OpenSSH（版本与校验和钉死在这里；微软会不定期重发 ISO，校验和变了就拒绝使用） ------
# Windows Server 2022 评估版（英文，180 天，build 20348.169，微软评估中心 2021-08 发布的 ISO；实测 SHA-256 与社区公布值一致）。
IMAGE_NAME='Windows Server 2022 SERVERSTANDARDCORE'   # 按名称选映像（install.wim 里 1=Standard Core、2=Standard 桌面体验、3/4=Datacenter），避免下标漂移官方入口：https://www.microsoft.com/evalcenter/evaluate-windows-server-2022
ISO_SERVER_URL='https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&culture=en-us&country=US'
ISO_SERVER_SHA256=${WINLAB_ISO_SHA256:-3e4fa6d8507b554856fc9ca6079cc402df11a8b79344871669f0251535255325}
ISO_SERVER_FILE=server2022-eval-x64-en-us.iso
# Windows 10 企业评估版（#12：复现「没有 WebView2 Runtime 的 Win10」）；90 天评估，build 19045.2006（22H2，2022-09 发布），SHA-256 为本机下载后的实测值。
ISO_W10_URL='https://go.microsoft.com/fwlink/p/?LinkID=2208844&clcid=0x409&culture=en-us&country=US'
ISO_W10_SHA256=${WINLAB_W10_ISO_SHA256:-ef7312733a9f5d7d51cfa04ac497671995674ca5e1058d5164d6028f0938d668}
ISO_W10_FILE=win10-eval-x64-en-us.iso
IMAGE_NAME_W10='Windows 10 Enterprise Evaluation'
W10_VM=winlab-w10; W10_MEM_MB=${WINLAB_W10_MEM_MB:-3072}
SSH_MSI_URL=https://github.com/PowerShell/Win32-OpenSSH/releases/download/10.0.0.0p2-Preview/OpenSSH-Win64-v10.0.0.0.msi
SSH_MSI_SHA256=ddec9c53864280759cf9f74791cefd387100e3946aa849a1c138a4ed1b96b7d9
SSH_MSI_FILE=OpenSSH-Win64-v10.0.0.0.msi

D_ISO=$WINLAB_HOME/iso; D_DISK=$WINLAB_HOME/disks; D_CFG=$WINLAB_HOME/cfg; D_LOG=$WINLAB_HOME/logs
D_SEC=$WINLAB_HOME/secrets; D_OUT=$WINLAB_HOME/out
CREDS=$D_SEC/creds.env; SSH_KEY=$D_SEC/id_ed25519; KNOWN=$D_SEC/known_hosts

say()  { printf '\033[1;34m[winlab]\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[1;33m[winlab] 警告：\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[winlab] 错误：\033[0m %s\n' "$*" >&2; exit 1; }
V()    { virsh -c "$URI" "$@"; }
now()  { date +%s; }
# 注意：pipefail 下 `cmd | grep -q` 会因 grep 提前退出触发 SIGPIPE 而误判，所以先把输出捕获进变量。
running() { local st; st=$(V domstate "$1" 2>/dev/null) || return 1; [ "$st" = running ]; }
# 按「Active:」那一行判断：旧写法 *"Active:"*yes* 会把下一行的 "Persistent: yes" 也算进去，未启动的网络被误判为已启动。
net_active() { local o; o=$(V net-info "$NET_NAME" 2>/dev/null) || return 1; [[ $o =~ (^|$'\n')Active:[[:space:]]+yes ]]; }
fmt()  { printf '%dm%02ds' $(($1 / 60)) $(($1 % 60)); }

# ---- 环境检查 -----------------------------------------------------------------------------------
preflight() {
  local miss=()
  for c in virsh qemu-img genisoimage curl sha256sum ssh ssh-keygen openssl; do command -v "$c" >/dev/null || miss+=("$c"); done
  [ ${#miss[@]} -eq 0 ] || die "缺少命令：${miss[*]}。先运行 ./winlab.sh setup-host"
  [ -r /dev/kvm ] && [ -w /dev/kvm ] || die "/dev/kvm 不可读写：需要 KVM，且当前用户在 kvm 组或有 ACL"
  V uri >/dev/null 2>&1 || die "连不上 libvirt（$URI）：当前用户需要在 libvirt 组（加组后重新登录），见 ./winlab.sh setup-host"
  [ -x /usr/bin/qemu-system-x86_64 ] || die "缺少 qemu-system-x86_64"
  local need=$((${1:-$MEM_CAP_MB}))
  [ "$need" -le "$MEM_CAP_MB" ] || die "两台虚拟机合计内存 ${need} MB 超过上限 ${MEM_CAP_MB} MB（宿主 13 GB，见 README 资源约束）"
  local avail; avail=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
  if [ "$avail" -lt "$need" ] && [ "${WINLAB_FORCE:-0}" != 1 ]; then
    die "宿主可用内存 ${avail} MB < 需要的 ${need} MB。先关掉别的负载，或设 WINLAB_FORCE=1 硬上（会换页，很慢，可能拖垮宿主）"
  fi
  local free; free=$(df -Pm "$WINLAB_HOME" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)
  [ "${free:-0}" -gt 40000 ] || warn "$WINLAB_HOME 所在分区可用空间 ${free:-?} MB，建议 ≥ 40 GB（ISO 5 GB + 两块磁盘）"
}

MARKER=$WINLAB_HOME/.touchad-winlab   # 「这是 winlab 创建的目录」的标记；down 只删有标记的目录

ensure_dirs() {
  # 标记文件只在「新建」或「空」目录里写：往一个已有内容的目录里补标记，等于给任意目录（如 WINLAB_HOME 设错成别的项目）
  # 盖上「可被 down 删除」的章。已有内容又没标记的目录一律拒绝，需要的话请手动确认后自行 touch。
  if [ ! -f "$MARKER" ]; then
    if [ -d "$WINLAB_HOME" ] && [ -n "$(ls -A "$WINLAB_HOME" 2>/dev/null)" ]; then
      die "$WINLAB_HOME 已有内容但没有 winlab 标记文件（.touchad-winlab），不像是本脚本创建的目录；换一个空目录（WINLAB_HOME），或确认无误后手动 touch $MARKER"
    fi
    mkdir -p "$WINLAB_HOME"
    echo "touchad winlab (#51)：./winlab.sh down 只会清理带本标记的目录" > "$MARKER"
  fi
  mkdir -p "$D_ISO" "$D_DISK" "$D_CFG" "$D_LOG" "$D_SEC" "$D_OUT"
  # setup-host 给 $WINLAB_HOME 设了 libvirt-qemu 的默认 ACL（新文件会继承它，且盖过 umask）。
  # 口令与私钥不能继承它（ssh 会因 mask 位拒绝私钥）；配置目录里的暂存文件含口令，同样不继承，
  # libvirt-qemu 只对其中的配置光盘文件另授 r（见 grant_qemu）。
  setfacl -R -b "$D_SEC" "$D_CFG" 2>/dev/null || true
  chmod 700 "$D_SEC" "$D_CFG"; chmod 600 "$D_SEC"/* 2>/dev/null || true
  setfacl -m u:libvirt-qemu:x "$D_CFG" 2>/dev/null || true
  # 旧版本留下的串口日志是 666：收紧为 属主 + libvirt-qemu。
  local f; for f in "$D_LOG"/*.serial.log; do [ -f "$f" ] && grant_qemu "$f" rw; done
  return 0
}

# 给 libvirt-qemu 单独授权某个文件（权限 perm 形如 r / rw），同时保证属主自己仍可读写。
grant_qemu() { # file perm
  chmod 600 "$1"
  # setfacl 失败就报错，不退回放宽组权限的 chmod 660（组里可能有别的用户）。
  setfacl -m "u:libvirt-qemu:$2,u:$(id -un):rw" "$1" || die "setfacl 授权失败：$1（需要 acl 包与支持 ACL 的文件系统，先运行 ./winlab.sh setup-host）"
}

# 含口令的暂存文件与配置光盘：无论成功、失败还是 Ctrl-C，退出时都删除（口令只留在 secrets 里和客机内部）。
CLEAN_PATHS=()
cleanup_paths() {
  local p
  for p in ${CLEAN_PATHS[@]+"${CLEAN_PATHS[@]}"}; do rm -rf -- "$p"; done
}
trap cleanup_paths EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# 替换模板里的 @IMAGE_NAME@/@HOSTNAME@/@PASSWORD@，值从环境变量 WL_IMAGE_NAME/WL_HOSTNAME/WL_PASSWORD 读，
# 不出现在任何命令行参数里（/proc/<pid>/cmdline 对同机其他用户可见，environ 不可见）。
render_tmpl() { # template > stdout
  awk '
    function sub_all(s, k, v,   out, i) {
      out = ""
      while ((i = index(s, k)) > 0) { out = out substr(s, 1, i - 1) v; s = substr(s, i + length(k)) }
      return out s
    }
    { l = $0
      l = sub_all(l, "@IMAGE_NAME@", ENVIRON["WL_IMAGE_NAME"])
      l = sub_all(l, "@HOSTNAME@", ENVIRON["WL_HOSTNAME"])
      l = sub_all(l, "@ADMIN_PASSWORD@", ENVIRON["WL_PASSWORD"])
      l = sub_all(l, "@PASSWORD@", ENVIRON["WL_PASSWORD"])
      print l }' "$1"
}

# libvirt-qemu 需要能进入 $HOME 并读写工作目录（见 README「宿主准备」）。
check_acl() {
  if command -v getfacl >/dev/null && ! grep -q 'user:libvirt-qemu' <(getfacl -p "$WINLAB_HOME" 2>/dev/null); then
    die "libvirt-qemu 不能访问 $WINLAB_HOME：运行 ./winlab.sh setup-host（会用 setfacl 授权，不改 chmod）"
  fi
}

gen_pw() { printf 'Wl-%s-9aZ!' "$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 16)"; }

ensure_secrets() {
  if [ ! -f "$CREDS" ]; then
    ( umask 077
      { echo "ADMIN_PASSWORD='$(gen_pw)'"
        echo "DSRM_PASSWORD='$(gen_pw)'"
        echo "USER_PASSWORD='$(gen_pw)'"; } > "$CREDS" )
    say "已在本机生成随机口令：$CREDS（0600，不入库）"
  fi
  [ -f "$SSH_KEY" ] || ssh-keygen -q -t ed25519 -N '' -C 'touchad-winlab' -f "$SSH_KEY"
  # shellcheck disable=SC1090
  . "$CREDS"
}

# ---- ISO ---------------------------------------------------------------------------------------
verify_sha() { # file expected
  # 5 GB 的 ISO 每次 up 都重算要好几分钟：校验通过后记下「大小:修改时间:哈希」，没变就不重算。
  local stamp="$1.verified" key; key="$(stat -L -c '%s:%Y' "$1" 2>/dev/null):$(echo "$2" | tr 'A-F' 'a-f')"
  if [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$key" ]; then return 0; fi
  local got; got=$(sha256sum "$1" | awk '{print tolower($1)}')
  [ "$got" = "$(echo "$2" | tr 'A-F' 'a-f')" ] || die "$1 的 SHA-256 不符：期望 $2，实际 $got。拒绝使用。若微软已重发 ISO，核对评估中心页面的校验和后用 WINLAB_ISO_SHA256=<新值> 覆盖。"
  echo "$key" > "$stamp"
}

cmd_fetch() {
  ensure_dirs
  local iso=$D_ISO/$ISO_SERVER_FILE
  if [ -n "${WINLAB_ISO:-}" ]; then
    [ -f "$WINLAB_ISO" ] || die "WINLAB_ISO 指向的文件不存在：$WINLAB_ISO"
    say "校验本地 ISO：$WINLAB_ISO"; verify_sha "$WINLAB_ISO" "$ISO_SERVER_SHA256"
    ln -sfn "$(readlink -f "$WINLAB_ISO")" "$iso"
  elif [ -e "$iso" ]; then
    say "ISO 已就绪：$iso（校验 SHA-256…）"; verify_sha "$iso" "$ISO_SERVER_SHA256"
  else
    say "下载 Windows Server 2022 评估版 ISO（约 5 GB，可断点续传）…"
    say "使用即表示你接受微软评估版许可条款：https://www.microsoft.com/evalcenter/"
    curl -L -C - --retry 5 --fail -o "$iso.part" "$ISO_SERVER_URL"
    verify_sha "$iso.part" "$ISO_SERVER_SHA256"; mv "$iso.part" "$iso"
  fi
  local msi=$D_ISO/$SSH_MSI_FILE
  if [ ! -f "$msi" ]; then
    say "下载 Win32-OpenSSH MSI（用于宿主→虚拟机的公钥 SSH 通道）…"
    curl -L --retry 3 --fail -o "$msi.part" "$SSH_MSI_URL"; verify_sha "$msi.part" "$SSH_MSI_SHA256"; mv "$msi.part" "$msi"
  else verify_sha "$msi" "$SSH_MSI_SHA256"; fi
}

# ---- libvirt 对象 -------------------------------------------------------------------------------
ensure_network() {
  if ! V net-info "$NET_NAME" >/dev/null 2>&1; then
    # 有 <ip> 但没有 <forward> 与 <dhcp>：隔离网络，宿主有地址，虚拟机之间与宿主互通，其余哪里都去不了。
    local x; x=$(mktemp)
    cat > "$x" <<EOF
<network>
  <name>$NET_NAME</name>
  <bridge name='$NET_BRIDGE' stp='off' delay='0'/>
  <ip address='$NET_GW' prefix='$NET_PREFIX'/>
</network>
EOF
    V net-define "$x" >/dev/null; rm -f "$x"
  fi
  # 已存在的同名网络可能被人改过：有 <forward>（NAT/路由）或 <dhcp> 就不再是隔离网络，拒绝使用。
  if V net-dumpxml "$NET_NAME" 2>/dev/null | grep -Eq '<(forward|dhcp)'; then
    die "libvirt 网络 $NET_NAME 带有 forward/dhcp，不是隔离网络；先 ./winlab.sh down 再重建"
  fi
  net_active || V net-start "$NET_NAME" >/dev/null
  V net-autostart --disable "$NET_NAME" >/dev/null 2>&1 || true
}

domain_xml() { # name mem_mb disk cfgiso serial [bootiso]
  cat <<EOF
<domain type='kvm'>
  <name>$1</name>
  <memory unit='MiB'>$2</memory>
  <currentMemory unit='MiB'>$2</currentMemory>
  <vcpu>$VM_CPUS</vcpu>
  <os><type arch='x86_64' machine='q35'>hvm</type><boot dev='hd'/><boot dev='cdrom'/></os>
  <features><acpi/><apic/><hyperv><relaxed state='on'/><vapic state='on'/><spinlocks state='on' retries='8191'/></hyperv></features>
  <cpu mode='host-passthrough'/>
  <clock offset='utc'><timer name='hypervclock' present='yes'/><timer name='rtc' tickpolicy='catchup'/><timer name='hpet' present='no'/></clock>
  <on_poweroff>destroy</on_poweroff><on_reboot>restart</on_reboot><on_crash>destroy</on_crash>
  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>
    <disk type='file' device='disk'><driver name='qemu' type='qcow2' cache='writeback' discard='unmap'/><source file='$3'/><target dev='sda' bus='sata'/></disk>
    <disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='${6:-$D_ISO/$ISO_SERVER_FILE}'/><target dev='sdb' bus='sata'/><readonly/></disk>
    <disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='$4'/><target dev='sdc' bus='sata'/><readonly/></disk>
    <interface type='network'><source network='$NET_NAME'/><model type='e1000e'/></interface>
    <serial type='file'><source path='$5' append='on'/><target type='isa-serial' port='0'/></serial>
    <graphics type='vnc' port='-1' autoport='yes' listen='127.0.0.1'><listen type='address' address='127.0.0.1'/></graphics>
    <video><model type='vga' vram='16384'/></video>
    <input type='tablet' bus='usb'/>
    <memballoon model='none'/>
  </devices>
</domain>
EOF
}

render_cfg() { # role hostname ip dnsserver
  local role=$1 host=$2 ip=$3 dns=$4
  local d=$D_CFG/$role
  CLEAN_PATHS+=("$d" "$D_CFG/$role.iso")   # 先登记再创建：中途失败也会被清掉
  rm -rf "$d" "$D_CFG/$role.iso"; mkdir -p "$d"
  # PowerShell 5.1 把无 BOM 的文件当 ANSI 读：统一加 UTF-8 BOM，避免注释/字符串里的中文被误解析。
  for f in bootstrap.ps1 winlab-setup.ps1; do { printf '\xef\xbb\xbf'; cat "$HERE/guest/$f"; } > "$d/$f"; done
  WL_IMAGE_NAME=$IMAGE_NAME WL_HOSTNAME=$host WL_PASSWORD=$ADMIN_PASSWORD \
    render_tmpl "$HERE/guest/autounattend.xml.tmpl" > "$d/autounattend.xml"
  cat > "$d/config.json" <<EOF
{ "role": "$role", "hostname": "$host", "ip": "$ip", "prefix": $NET_PREFIX, "dnsServer": "$dns",
  "domain": "$DOMAIN", "netbios": "$NETBIOS", "dcIp": "$DC_IP",
  "adminPassword": "$ADMIN_PASSWORD", "dsrmPassword": "$DSRM_PASSWORD", "userPassword": "$USER_PASSWORD",
  "sshPublicKey": "$(cat "$SSH_KEY.pub")" }
EOF
  cp "$D_ISO/$SSH_MSI_FILE" "$d/"
  genisoimage -quiet -V WINLAB -J -r -o "$D_CFG/$role.iso" "$d"
  rm -rf "$d"                               # 暂存目录（含口令的明文文件）用完即删，光盘随 EXIT 清理
  grant_qemu "$D_CFG/$role.iso" r
}

ssh_() { # role cmd...
  local ip; case $1 in dc) ip=$DC_IP;; member) ip=$MEMBER_IP;; *) die "角色应为 dc 或 member";; esac; shift
  ssh -i "$SSH_KEY" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$KNOWN" \
      -o LogLevel=ERROR -o ConnectTimeout=8 "Administrator@$ip" "$@"
}

# 等串口里出现 READY；沿途把 WINLAB 进度行转给终端；出现 ERROR 立即失败。
wait_ready() { # role vm timeout_s
  local role=$1 vm=$2 limit=$3 log=$D_LOG/$vm.serial.log t0 seen=0 n down=0
  t0=$(now)
  while :; do
    if [ -f "$log" ]; then
      n=$(wc -l < "$log")
      if [ "$n" -gt "$seen" ]; then tail -n +"$((seen + 1))" "$log" | tr -d '\r' | grep '^WINLAB ' | sed "s/^WINLAB /  [$role] /" >&2 || true; seen=$n; fi
      grep -q "WINLAB .*ERROR" "$log" && die "$role 配置失败，见 $log（及虚拟机内 C:\\winlab\\setup.log）"
      grep -q "WINLAB .*READY role=$role" "$log" && return 0
    fi
    # 客机重启时 libvirt 会短暂报告非 running：连续 4 次（约 40 秒）都不在运行才算真的挂了
    if running "$vm"; then down=0; else down=$((down + 1)); [ "$down" -lt 4 ] || die "$vm 已不在运行（见 $log）"; fi
    [ $(($(now) - t0)) -lt "$limit" ] || die "$role 超过 $(fmt "$limit") 仍未就绪；VNC：$(V vncdisplay "$vm" 2>/dev/null)"
    sleep 10
  done
}

# 弹出安装光盘与配置光盘，并确认虚拟机持久配置里已不再引用它们：之后配置光盘文件会被删除，
# 定义里残留引用会让 start / snapshot-revert 失败。弹不出来就报错，不留着「口令光盘」。
eject_media() { # vm
  local dev
  for dev in sdb sdc; do
    V change-media "$1" "$dev" --eject --config --live >/dev/null 2>&1 || V change-media "$1" "$dev" --eject --config >/dev/null 2>&1 || true
  done
  if V domblklist "$1" --inactive 2>/dev/null | awk '$1=="sdb"||$1=="sdc"{print $2}' | grep -qv '^-$'; then
    die "$1 的光盘没有成功弹出（virsh domblklist $1 --inactive 里 sdb/sdc 仍有来源）；为避免残留含口令的配置光盘，已中止"
  fi
}

build_vm() { # role vm host ip dns mem
  local role=$1 vm=$2 host=$3 ip=$4 dns=$5 mem=$6 t0
  t0=$(now)
  if V dominfo "$vm" >/dev/null 2>&1; then
    # 幂等：已存在就不重建；若上次中断在安装途中（串口里还没有 READY），接着等。
    if ! grep -qs "WINLAB .*READY role=$role" "$D_LOG/$vm.serial.log"; then
      # 配置光盘在上次退出时已删除（含口令，不留盘）；虚拟机定义里还挂着它，重新启动前要重做一份。
      running "$vm" || { render_cfg "$role" "$host" "$ip" "$dns"; V start "$vm" >/dev/null; }
      say "$vm 上次未完成，继续等待就绪…"; wait_ready "$role" "$vm" "${WINLAB_BUILD_TIMEOUT:-5400}"; eject_media "$vm"
    else say "$vm 已存在且就绪，跳过（要重建先 ./winlab.sh down）"; fi
    return
  fi
  local disk=$D_DISK/$vm.qcow2 log=$D_LOG/$vm.serial.log
  ssh-keygen -q -R "$ip" -f "$KNOWN" >/dev/null 2>&1 || true   # 重建后主机密钥会变；accept-new 只在第一次信任
  render_cfg "$role" "$host" "$ip" "$dns"
  qemu-img create -q -f qcow2 "$disk" "${DISK_GB}G"
  : > "$log"; grant_qemu "$log" rw          # 串口日志只给属主与 libvirt-qemu，不再 666
  local x; x=$(mktemp); domain_xml "$vm" "$mem" "$disk" "$D_CFG/$role.iso" "$log" > "$x"
  V define "$x" >/dev/null; rm -f "$x"
  V start "$vm" >/dev/null
  say "$vm 已启动（无人值守安装 Windows，约 15–25 分钟）；VNC $(V vncdisplay "$vm" 2>/dev/null)"
  # 安装光盘的「Press any key to boot from CD」：磁盘为空时持续按回车直到进入安装程序。
  for _ in $(seq 1 45); do V send-key "$vm" KEY_ENTER >/dev/null 2>&1 || true; sleep 1; done
  wait_ready "$role" "$vm" "${WINLAB_BUILD_TIMEOUT:-5400}"
  eject_media "$vm"
  rm -rf "$D_CFG/$role" "$D_CFG/$role.iso"   # 口令只在配置光盘里，装好就删（失败/中断时由 EXIT trap 删）
  say "$vm 就绪，用时 $(fmt $(($(now) - t0)))"
}

fetch_ca() {
  local b64; b64=$(ssh_ dc '[Convert]::ToBase64String([IO.File]::ReadAllBytes("C:\winlab\ca.cer"))' | tr -d '\r\n')
  { echo '-----BEGIN CERTIFICATE-----'; echo "$b64" | fold -w64; echo '-----END CERTIFICATE-----'; } > "$D_OUT/ca.pem"
  say "域控实验 CA（仅公钥）：$D_OUT/ca.pem"
}

# ---- 命令 ---------------------------------------------------------------------------------------
cmd_up() {
  local what=${1:-all} t0; t0=$(now)
  ensure_dirs; check_acl
  case $what in all) preflight $((DC_MEM_MB + MEMBER_MEM_MB));; dc) preflight "$DC_MEM_MB";; member) preflight "$MEMBER_MEM_MB";; *) die "up [all|dc|member]";; esac
  ensure_secrets; cmd_fetch; ensure_network
  [ "$what" = member ] || build_vm dc "$DC_VM" "$DC_HOST" "$DC_IP" "$DC_IP" "$DC_MEM_MB"
  [ "$what" = member ] && ! running "$DC_VM" && die "成员机依赖域控：先 ./winlab.sh start 或 up dc"
  [ "$what" = member ] || fetch_ca
  [ "$what" = dc ] || build_vm member "$MEMBER_VM" "$MEMBER_HOST" "$MEMBER_IP" "$DC_IP" "$MEMBER_MEM_MB"
  if [ "$what" = all ]; then
    say "两台都就绪，开始做干净快照 '$SNAPSHOT'（先优雅关机）…"
    cmd_snapshot "$SNAPSHOT" --restart
  fi
  say "全部完成，总用时 $(fmt $(($(now) - t0)))。运行 ./winlab.sh env 取测试环境变量。"
}

# ---- 销毁（down）的安全检查 ----------------------------------------------------------------------
# libvirt 的虚拟机与网络按固定名字全局生效，不属于某个目录，所以销毁前必须证明「它们是这个实验目录建的」，
# 否则 WINLAB_HOME 设错/不存在/sudo 丢变量时会销毁别的环境里的同名虚拟机。按顺序检查，任何一步不过都报错退出，且此前不删任何东西：
#   1) 实验目录里必须有标记文件（不论目录是否存在：不存在就是没有）；
#   2) 先探活 libvirt：连不上就报错退出。「读不到」必须与「不存在」区分开，不能把连接失败当成「没有这台虚拟机」；
#   3) 要删的目录本身必须真实位于实验目录里（符号链接指到外面就拒绝）；
#   4) 每个虚拟机的 device=disk 磁盘都在这个实验目录下、至少一块在 disks/ 里（光盘不参与核对）；
#   5) 网络按固定网桥/网段、且无 forward/dhcp 判断。以上全部核对完才开始销毁，读不出来的一律按失败处理。
require_marker() {
  case "$WINLAB_HOME" in ''|/|"$HOME"|"$HOME"/) die "WINLAB_HOME=$WINLAB_HOME 不安全，拒绝销毁";; esac
  [ -f "$MARKER" ] || die "$WINLAB_HOME 里没有 winlab 标记文件（.touchad-winlab）：这不是本脚本搭建过的实验目录（或 WINLAB_HOME 设错、sudo 丢了环境变量），拒绝销毁任何虚拟机或网络；确认无误后可手动 touch 该文件"
}
# 先探活 libvirt：连不上必须报错退出，不能把「查不到虚拟机」当成「不存在」而去删磁盘与口令。结果存进 DEFINED_VMS。
probe_libvirt() {
  DEFINED_VMS=$(V list --all --name 2>/dev/null) || die "连不上 libvirt（$URI）：libvirtd 没在运行，或当前用户不在 libvirt 组（加组后需重新登录，见 ./winlab.sh setup-host）。未删除任何文件"
}
# 要清理的目录必须真实位于实验目录里：符号链接指到外面时，rm -rf 会删到实验目录之外的文件。
lab_layout_ok() { # dir...
  local d p home_real
  home_real=$(realpath -m -- "$WINLAB_HOME")
  for d in "$@"; do
    p=$(realpath -m -- "$d")
    case $p in
      "$home_real"/*) ;;
      *) die "$d 实际位于实验目录（$WINLAB_HOME）之外（$p），拒绝清理，未删除任何文件";;
    esac
  done
}
# 0 = 虚拟机未定义（无事可做）；1 = 属于本实验目录；2 = 不属于，或读不出（没有磁盘在实验目录里、磁盘路径逃出实验目录、读不出磁盘列表）。
# 只核对 device=disk：安装光盘等 cdrom 可能挂在域控上、路径在实验目录之外，不影响归属判断。依赖 probe_libvirt 填好的 DEFINED_VMS。
dom_owner() { # vm
  local vm=$1 out src p home_real disks_real n=0 have_disk=0
  grep -qxF -- "$vm" <<<"$DEFINED_VMS" || return 0
  out=$(V domblklist "$vm" --details 2>/dev/null) || return 2
  home_real=$(realpath -m -- "$WINLAB_HOME"); disks_real=$(realpath -m -- "$D_DISK")
  while IFS= read -r src; do
    [ -n "$src" ] && [ "$src" != - ] || continue
    n=$((n + 1)); p=$(realpath -m -- "$src")
    case $p in
      "$home_real"/*) ;;
      *) return 2;;
    esac
    case $p in "$disks_real"/*) have_disk=1;; esac
  done < <(awk 'NR > 2 && $2 == "disk" {sub(/^ *[^ ]+ +[^ ]+ +[^ ]+ +/, ""); print}' <<<"$out")
  [ "$n" -gt 0 ] && [ "$have_disk" -eq 1 ] || return 2
  return 1
}
# 销毁并取消定义一台已核对为本实验目录所有的虚拟机。取消定义失败就报错退出（此前还没删任何文件）。
destroy_vm() { # vm
  local names
  V destroy "$1" >/dev/null 2>&1 || true
  V undefine "$1" --snapshots-metadata --nvram >/dev/null 2>&1 || V undefine "$1" --snapshots-metadata >/dev/null 2>&1 || V undefine "$1" >/dev/null 2>&1 || true
  names=$(V list --all --name 2>/dev/null) || die "读不到 libvirt 的虚拟机列表，无法确认 $1 已取消定义，未删除任何文件"
  if grep -qxF -- "$1" <<<"$names"; then die "没能取消定义 $1（可手动执行 virsh undefine $1 看报错），未删除任何文件"; fi
}
# 网络状态：0 = 不存在；1 = 本脚本建的隔离网络；2 = 同名但不是（网桥/网段不符，或带 forward/dhcp）。读不到就报错退出。
net_state() {
  local names x
  names=$(V net-list --all --name 2>/dev/null) || die "读不到 libvirt 的网络列表，未删除任何文件"
  grep -qxF -- "$NET_NAME" <<<"$names" || return 0
  x=$(V net-dumpxml "$NET_NAME" 2>/dev/null) || die "读不出网络 $NET_NAME 的配置，未删除任何文件"
  if [[ $x == *"bridge name='$NET_BRIDGE'"* && $x == *"address='$NET_GW'"* && $x != *"<forward"* && $x != *"<dhcp"* ]]; then return 1; fi
  return 2
}

cmd_down() {
  require_marker
  probe_libvirt
  lab_layout_ok "$D_DISK" "$D_CFG" "$D_LOG" "$D_SEC" "$D_OUT"
  [ "${1:-}" != --purge ] || lab_layout_ok "$D_ISO"
  # 虚拟机与网络都核对完才动手：任何一台虚拟机读不出、不属于本实验目录，就什么都不销毁（不做「销毁到一半」的清理）。
  local owned=() vm rc net_rc=0
  for vm in "$W10_VM" "$DC_VM" "$MEMBER_VM"; do
    rc=0; dom_owner "$vm" || rc=$?
    case $rc in
      0) ;;
      1) owned+=("$vm");;
      *) die "虚拟机 $vm 的磁盘不在 $WINLAB_HOME 下（或读不出磁盘列表），不是这个实验目录建的；为避免误伤，什么都没销毁。确认 WINLAB_HOME 是否正确（是否被 sudo/包装脚本改过）";;
    esac
  done
  net_state || net_rc=$?
  say "销毁：虚拟机、磁盘、快照、隔离网络、本机口令与 SSH 密钥（ISO 缓存保留；加 --purge 一并删除）"
  for vm in "${owned[@]}"; do destroy_vm "$vm"; done
  case $net_rc in
    0) ;;
    1) V net-destroy "$NET_NAME" >/dev/null 2>&1 || true
       V net-undefine "$NET_NAME" >/dev/null 2>&1 || die "没能取消定义网络 $NET_NAME，未删除任何文件（重跑 down 可继续）";;
    *) warn "网络 $NET_NAME 不是本脚本创建的隔离网络（网桥/网段不符或带 forward/dhcp），未动";;
  esac
  rm -rf "$D_DISK" "$D_CFG" "$D_LOG" "$D_SEC" "$D_OUT"
  [ "${1:-}" = --purge ] && rm -rf "$D_ISO"
  say "已销毁。"
}

cmd_status() {
  for vm in "$DC_VM" "$MEMBER_VM"; do
    printf '%-12s ' "$vm"; V domstate "$vm" 2>/dev/null || echo "未创建"
  done
  V net-info "$NET_NAME" 2>/dev/null | grep -E 'Active|Bridge' | tr '\n' ' ' || true; echo
  for vm in "$DC_VM" "$MEMBER_VM"; do V snapshot-list "$vm" --name 2>/dev/null | sed "s/^/  快照($vm): /" | grep -v ': $' || true; done
  echo "内存预算：DC ${DC_MEM_MB} MB + 成员机 ${MEMBER_MEM_MB} MB（上限 ${MEM_CAP_MB} MB）；宿主可用 $(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo) MB"
}

wait_down() { # vm
  local t0; t0=$(now)
  while running "$1"; do
    [ $(($(now) - t0)) -lt 180 ] || { warn "$1 优雅关机超时，强制断电"; V destroy "$1" >/dev/null; break; }
    sleep 3
  done
}

cmd_stop() {
  for vm in "$MEMBER_VM" "$DC_VM"; do running "$vm" && V shutdown "$vm" >/dev/null || true; done
  for vm in "$MEMBER_VM" "$DC_VM"; do wait_down "$vm"; done
  say "已关机。"
}

cmd_start() {
  ensure_dirs; check_acl; preflight $((DC_MEM_MB + MEMBER_MEM_MB)); ensure_network
  local t0; t0=$(now)
  running "$DC_VM" || V start "$DC_VM" >/dev/null
  until nc -z -w2 "$DC_IP" 636 2>/dev/null && nc -z -w2 "$DC_IP" 88 2>/dev/null; do [ $(($(now) - t0)) -lt 600 ] || die "域控 10 分钟内没起来"; sleep 3; done
  say "域控 LDAPS 可达（$(fmt $(($(now) - t0)))）"
  if [ "${1:-}" != --dc-only ]; then
    running "$MEMBER_VM" || V start "$MEMBER_VM" >/dev/null
    until nc -z -w2 "$MEMBER_IP" 5985 2>/dev/null; do [ $(($(now) - t0)) -lt 900 ] || die "成员机 15 分钟内没起来"; sleep 3; done
    say "成员机 WinRM 可达（累计 $(fmt $(($(now) - t0)))）"
  fi
}

cmd_snapshot() {
  local name=${1:-$SNAPSHOT} t0; t0=$(now)
  cmd_stop
  for vm in "$DC_VM" "$MEMBER_VM"; do
    V snapshot-delete "$vm" "$name" >/dev/null 2>&1 || true
    V snapshot-create-as "$vm" "$name" --description "winlab 干净状态（两台须成对快照/还原）" --atomic >/dev/null
  done
  say "快照 '$name' 完成（离线快照，两台成对），用时 $(fmt $(($(now) - t0)))"
  [ "${2:-}" = --restart ] && cmd_start || true
}

cmd_restore() {
  local name=${1:-$SNAPSHOT} t0; t0=$(now)
  for vm in "$MEMBER_VM" "$DC_VM"; do V destroy "$vm" >/dev/null 2>&1 || true; done
  for vm in "$DC_VM" "$MEMBER_VM"; do V snapshot-revert "$vm" "$name" >/dev/null || die "$vm 没有快照 '$name'；先 ./winlab.sh up，或评估版过期后重建"; done
  say "已还原到 '$name'（$(fmt $(($(now) - t0)))）；./winlab.sh start 启动"
  cmd_start
  say "从快照还原到可用，总计 $(fmt $(($(now) - t0)))"
}

cmd_reset() { cmd_restore "${1:-$SNAPSHOT}"; }

cmd_env() {
  ensure_dirs; [ -f "$CREDS" ] || die "还没有搭建：先 ./winlab.sh up"
  # shellcheck disable=SC1090
  . "$CREDS"
  cat <<EOF
export TOUCHAD_WINLAB=1
export TOUCHAD_WINLAB_DC_HOST=$(echo "$DC_HOST.$DOMAIN" | tr 'A-Z' 'a-z')
export TOUCHAD_WINLAB_DC_ADDR=$DC_IP
export TOUCHAD_WINLAB_MEMBER_ADDR=$MEMBER_IP
export TOUCHAD_WINLAB_DOMAIN=$DOMAIN
export TOUCHAD_WINLAB_REALM=$REALM
export TOUCHAD_WINLAB_BASE_DN='$BASE_DN'
export TOUCHAD_WINLAB_USER=alice
export TOUCHAD_WINLAB_PASSWORD='$USER_PASSWORD'
export TOUCHAD_WINLAB_ADMIN_USER=Administrator
export TOUCHAD_WINLAB_ADMIN_PASSWORD='$ADMIN_PASSWORD'
export TOUCHAD_WINLAB_CA_FILE='$D_OUT/ca.pem'
EOF
}

cmd_test() { # 运行 -tags winlab 的集成测试
  local root; root=$(cd "$HERE/../.." && pwd)
  [ $# -gt 0 ] || set -- ./internal/protocol/... ./internal/service/...   # 必须是多个参数，写在双引号默认值里会变成一个包路径
  ( cd "$root" && eval "$(cmd_env)" && go test -count=1 -v -tags winlab "$@" )
}

cmd_ssh() { local r=${1:-}; [ -n "$r" ] || die "ssh dc|member [命令]"; shift; ssh_ "$r" "$@"; }

# 域控 LDAP 策略切换：default（出厂）| sign（要求 LDAP 签名）| strict（要求签名 + 通道绑定总是）。用于覆盖 #11/#21 的不同域控行为。
cmd_dc_policy() {
  local p=${1:-}; local ps
  case $p in
    default) ps='Remove-ItemProperty -Path $k -Name LDAPServerIntegrity,LdapEnforceChannelBinding -ErrorAction SilentlyContinue' ;;
    sign)    ps='Set-ItemProperty -Path $k -Name LDAPServerIntegrity -Value 2 -Type DWord -ErrorAction Stop; Remove-ItemProperty -Path $k -Name LdapEnforceChannelBinding -ErrorAction SilentlyContinue' ;;
    strict)  ps='Set-ItemProperty -Path $k -Name LDAPServerIntegrity -Value 2 -Type DWord -ErrorAction Stop; Set-ItemProperty -Path $k -Name LdapEnforceChannelBinding -Value 2 -Type DWord -ErrorAction Stop' ;;
    *) die "dc-policy default|sign|strict" ;;
  esac
  # 注册表写入失败要报错（Set-ItemProperty -ErrorAction Stop，且不吞掉 ssh 的失败退出码）；Restart-Service -Force 会停掉依赖 NTDS 的服务
  # （KDC 等）却不会再拉起，所以逐个启动。这里不能设全局 ErrorActionPreference=Stop：Restart-Service 对依赖服务的非终止错误
  # 会变成终止错误，中断后面的启动循环，留下一台没有 KDC 的域控（实测）。连接会随 NTDS 重启短暂中断，因此重启放在最后一步，失败与否由下面的读回确认。
  ssh_ dc "\$k='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters'; $ps; Restart-Service NTDS -Force; foreach (\$n in 'Netlogon','kdc','DNS','DFSR','ismserv') { Start-Service \$n -ErrorAction SilentlyContinue }" \
    || warn "切换命令的连接报错（NTDS 重启时连接可能中断），以下读回为准"
  say "已切换到 '$p'，等域控 LDAPS 恢复…"; sleep 20
  local t0; t0=$(now); until nc -z -w2 "$DC_IP" 636 2>/dev/null && nc -z -w2 "$DC_IP" 88 2>/dev/null; do [ $(($(now) - t0)) -lt 300 ] || die "域控没恢复"; sleep 3; done
  sleep 10   # 端口通了 NTDS 还要几秒才开始处理绑定/KDC 请求
  # 读回确认策略真的生效（缺失 = default）。
  local want_i want_c got
  case $p in default) want_i=-; want_c=-;; sign) want_i=2; want_c=-;; strict) want_i=2; want_c=2;; esac
  got=$(ssh_ dc "\$k='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters'; \$i=(Get-ItemProperty \$k -Name LDAPServerIntegrity -EA SilentlyContinue).LDAPServerIntegrity; \$c=(Get-ItemProperty \$k -Name LdapEnforceChannelBinding -EA SilentlyContinue).LdapEnforceChannelBinding; if (\$null -eq \$i) {\$i='-'}; if (\$null -eq \$c) {\$c='-'}; \"\$i \$c\"" | tr -d '\r') \
    || die "读回域控策略失败（ssh 不通）"
  [ "$got" = "$want_i $want_c" ] || die "域控策略读回为「$got」，预期「$want_i $want_c」（LDAPServerIntegrity / LdapEnforceChannelBinding）"
  say "域控已按 '$p' 运行"
}

# ---- #12：Windows 10 企业评估版（无 WebView2 Runtime）复现 -------------------------------------------
# 与域环境相互独立：自己的虚拟机 winlab-w10，只接隔离网络（无外网，所以 WebView2 不会被自动装上），不加域、不做快照。
w10_fetch() {
  ensure_dirs
  local iso=$D_ISO/$ISO_W10_FILE
  if [ -n "${WINLAB_W10_ISO:-}" ]; then
    [ -f "$WINLAB_W10_ISO" ] || die "WINLAB_W10_ISO 不存在：$WINLAB_W10_ISO"
    verify_sha "$WINLAB_W10_ISO" "$ISO_W10_SHA256"; ln -sfn "$(readlink -f "$WINLAB_W10_ISO")" "$iso"
  elif [ -e "$iso" ]; then verify_sha "$iso" "$ISO_W10_SHA256"
  else
    say "下载 Windows 10 企业评估版 ISO（约 5.5 GB，可断点续传）；使用即表示接受微软评估版许可条款"
    curl -L -C - --retry 5 --fail -o "$iso.part" "$ISO_W10_URL"
    verify_sha "$iso.part" "$ISO_W10_SHA256"; mv "$iso.part" "$iso"
  fi
}

# 待测的 TouchAD 产物：WINLAB_TOUCHAD_DIR 里要有 TouchAD.exe 与 touchad-setup-*.exe（CI 的 touchad-Windows 产物里的 windows-amd64/）。
w10_artifact() {
  local d=${WINLAB_TOUCHAD_DIR:-}
  if [ -z "$d" ]; then
    command -v gh >/dev/null || die "设 WINLAB_TOUCHAD_DIR=<含 TouchAD.exe 与 touchad-setup-*.exe 的目录>（或装 gh 自动取最新 master 的 CI 产物；WINLAB_TOUCHAD_BRANCH=<分支> 改取该分支的）"
    d=$D_OUT/touchad-artifact; rm -rf "$d"; mkdir -p "$d"
    local rid; rid=$(gh run list --branch "${WINLAB_TOUCHAD_BRANCH:-master}" --workflow CI --status success --limit 1 --json databaseId --jq '.[0].databaseId')
    gh run download "$rid" -n touchad-Windows -D "$d" >&2; d=$d/windows-amd64
    say "使用 ${WINLAB_TOUCHAD_BRANCH:-master} 的 CI 产物（run $rid）"
  fi
  ls "$d"/TouchAD.exe "$d"/touchad-setup-*.exe >/dev/null 2>&1 || die "$d 里缺 TouchAD.exe 或 touchad-setup-*.exe"
  echo "$d"
}

w10_up() {
  ensure_dirs; check_acl; preflight "$W10_MEM_MB"; ensure_network; w10_fetch
  V dominfo "$W10_VM" >/dev/null 2>&1 && die "$W10_VM 已存在：./winlab.sh w10 down 后重来"
  if running "$DC_VM" || running "$MEMBER_VM"; then warn "域环境虚拟机还在运行，内存会很紧；建议先 ./winlab.sh stop"; fi
  local art pw d=$D_CFG/w10 log=$D_LOG/$W10_VM.serial.log disk=$D_DISK/$W10_VM.qcow2 t0; t0=$(now)
  art=$(w10_artifact); pw=$(gen_pw)
  rm -f "$D_OUT"/w10-scenario*.png "$D_OUT"/w10-final.png   # 上一轮的截图，不要被当成这一轮的
  CLEAN_PATHS+=("$d" "$D_CFG/w10.iso"); rm -rf "$d" "$D_CFG/w10.iso"; mkdir -p "$d"
  { printf '\xef\xbb\xbf'; cat "$HERE/guest/webview2-check.ps1"; } > "$d/check.ps1"
  WL_IMAGE_NAME=$IMAGE_NAME_W10 WL_HOSTNAME=WLW10 WL_PASSWORD=$pw render_tmpl "$HERE/guest/webview2-unattend.xml.tmpl" > "$d/autounattend.xml"
  cp "$art/TouchAD.exe" "$d/"; cp "$(ls "$art"/touchad-setup-*.exe | head -1)" "$d/touchad-setup.exe"
  genisoimage -quiet -V W10CFG -J -r -o "$D_CFG/w10.iso" "$d"; rm -rf "$d"; grant_qemu "$D_CFG/w10.iso" r
  qemu-img create -q -f qcow2 "$disk" 40G; : > "$log"; grant_qemu "$log" rw
  local x; x=$(mktemp); domain_xml "$W10_VM" "$W10_MEM_MB" "$disk" "$D_CFG/w10.iso" "$log" "$D_ISO/$ISO_W10_FILE" > "$x"
  V define "$x" >/dev/null; rm -f "$x"; V start "$W10_VM" >/dev/null
  say "$W10_VM 已启动（Windows 10 无人值守安装，约 15 分钟）；VNC $(V vncdisplay "$W10_VM" 2>/dev/null)"
  for _ in $(seq 1 45); do V send-key "$W10_VM" KEY_ENTER >/dev/null 2>&1 || true; sleep 1; done
  local seen=0 n tick=0
  while ! grep -q '^W10 READY' "$log"; do
    n=$(wc -l < "$log"); [ "$n" -gt "$seen" ] && { tail -n +"$((seen + 1))" "$log" | tr -d '\r' | grep '^W10 ' >&2 || true; seen=$n; }
    [ $(($(now) - t0)) -lt "${WINLAB_BUILD_TIMEOUT:-3600}" ] || die "超时；VNC $(V vncdisplay "$W10_VM")"
    # 场景 1：对话框出现后截图，再发 Esc（对话框的「退出」按钮）；场景 3：向导期间每隔 ~15 秒发 Enter，提示框出现后截图并选「否」，
    # 结束页启动应用后再截一张并发 Esc。
    tick=$((tick + 1))
    if grep -q 'scenario1-dialog' "$log" && [ ! -f "$D_OUT/w10-scenario1.png" ]; then
      sleep 2; w10_shot "$D_OUT/w10-scenario1.png" || true; V send-key "$W10_VM" KEY_ESC >/dev/null 2>&1 || true
    fi
    if grep -q 'scenario3-started' "$log" && ! grep -q 'scenario3-msgbox\|scenario3 msgbox-not-found' "$log" && [ $((tick % 3)) -eq 0 ]; then
      V send-key "$W10_VM" KEY_ENTER >/dev/null 2>&1 || true
    fi
    if grep -q 'scenario3-msgbox' "$log" && [ ! -f "$D_OUT/w10-scenario3.png" ]; then
      sleep 1; w10_shot "$D_OUT/w10-scenario3.png" || true; V send-key "$W10_VM" KEY_N >/dev/null 2>&1 || true
    fi
    if ! grep -q 'scenario3 installer finished' "$log" && [ $((tick % 3)) -eq 0 ] && { [ -f "$D_OUT/w10-scenario3.png" ] || grep -q 'scenario3 msgbox-not-found' "$log"; }; then
      V send-key "$W10_VM" KEY_ENTER >/dev/null 2>&1 || true   # 提示框之后的向导页（完成页）
    fi
    if grep -q 'scenario3-app-dialog' "$log" && [ ! -f "$D_OUT/w10-scenario3-app.png" ]; then
      sleep 2; w10_shot "$D_OUT/w10-scenario3-app.png" || true; V send-key "$W10_VM" KEY_ESC >/dev/null 2>&1 || true
    fi
    sleep 5
  done
  tail -n +"$((seen + 1))" "$log" | tr -d '\r' | grep '^W10 ' >&2 || true
  w10_shot "$D_OUT/w10-final.png" || true
  eject_media "$W10_VM"; rm -rf "$D_CFG/w10" "$D_CFG/w10.iso"   # 配置光盘里有本地管理员口令：成功后立即删（失败/中断由 EXIT trap 删）
  say "完成，用时 $(fmt $(($(now) - t0)))；日志 $log，截图 $D_OUT/w10-*.png"
}

w10_shot() { # [输出.png]
  local out=${1:-$D_OUT/w10-$(date +%H%M%S).png} tmp; tmp=$(mktemp)
  V screenshot "$W10_VM" "$tmp" >/dev/null || return 1
  if file "$tmp" | grep -q PNG; then mv "$tmp" "$out"; else
    python3 -I -c 'import sys;from PIL import Image;Image.open(sys.argv[1]).save(sys.argv[2])' "$tmp" "$out" 2>/dev/null || { mv "$tmp" "${out%.png}.ppm"; out=${out%.png}.ppm; }
    rm -f "$tmp"
  fi
  echo "$out"
}

w10_down() {
  require_marker
  probe_libvirt
  lab_layout_ok "$D_DISK" "$D_CFG" "$D_LOG"
  local rc=0; dom_owner "$W10_VM" || rc=$?
  case $rc in
    0) ;;
    1) destroy_vm "$W10_VM";;
    *) die "已跳过 $W10_VM（磁盘不在 $WINLAB_HOME 下，或读不出磁盘列表），未删任何文件";;
  esac
  rm -rf "$D_DISK/$W10_VM.qcow2" "$D_CFG/w10" "$D_CFG/w10.iso" "$D_LOG/$W10_VM.serial.log"; say "$W10_VM 已销毁"
}
cmd_w10() {
  local sub=${1:-}; shift || true
  case $sub in
    up) w10_up "$@";;
    shot) w10_shot "$@";;
    log) cat "$D_LOG/$W10_VM.serial.log";;
    down) w10_down;;
    *) die "w10 up|shot [文件]|log|down";;
  esac
}

cmd_vnc() { V vncdisplay "${1:-$DC_VM}"; }

cmd_setup_host() {
  cat <<EOF
将运行（需要 sudo；会改宿主：安装 libvirt/QEMU、把 $USER 加入 libvirt 组、给 libvirt-qemu 开访问权限）：
  apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients genisoimage acl netcat-openbsd openssh-client wimtools p7zip-full
  usermod -aG libvirt $USER                      # 重新登录后生效
  setfacl -m u:libvirt-qemu:x  \$HOME \$HOME/.local \$HOME/.local/share
  setfacl -R -m u:libvirt-qemu:rwX -m d:u:libvirt-qemu:rwX $WINLAB_HOME
EOF
  [ "${1:-}" = --yes ] || { echo "加 --yes 执行。"; return; }
  sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients genisoimage acl netcat-openbsd openssh-client wimtools p7zip-full
  sudo usermod -aG libvirt "$USER"
  ensure_dirs
  sudo setfacl -m u:libvirt-qemu:x "$HOME" "$HOME/.local" "$HOME/.local/share" 2>/dev/null || true
  sudo setfacl -R -m u:libvirt-qemu:rwX -m d:u:libvirt-qemu:rwX "$WINLAB_HOME"
  say "完成。重新登录（或 newgrp libvirt）后再运行 ./winlab.sh up"
}

cmd_help() {
  cat <<'EOF'
winlab.sh <命令>
  setup-host [--yes]   安装 libvirt/QEMU、授权（需要 sudo，只需一次）
  fetch                下载并校验评估版 ISO 与 OpenSSH（WINLAB_ISO=/path/to.iso 可改用本地 ISO）
  up [all|dc|member]   一键搭建：域控 + 已加域成员机，装好后自动做干净快照
  down [--purge]       销毁虚拟机/磁盘/快照/网络/口令（--purge 连 ISO 缓存一起删）
  start | stop         按需启停（stop 优雅关机）
  snapshot [名称]      重新做离线快照（两台成对）
  restore | reset      从快照还原到干净状态并启动
  status               虚拟机、网络、快照与内存预算
  env                  打印 -tags winlab 集成测试用的环境变量（export 语句）
  test [go 包...]      eval 环境变量后运行 go test -tags winlab
  ssh dc|member [命令] 经公钥 SSH 在虚拟机里执行 PowerShell
  dc-policy default|sign|strict   切换域控的 LDAP 签名/通道绑定策略
  vnc [虚拟机名]       显示 VNC 地址（仅 127.0.0.1）
  w10 up|shot|log|down 复现 #12：Windows 10 企业评估版（无 WebView2）上运行 TouchAD，记录行为并截图
EOF
}

main() {
  local c=${1:-help}; shift || true
  case $c in
    setup-host) cmd_setup_host "$@";; fetch) cmd_fetch;; up) cmd_up "$@";; down) cmd_down "$@";;
    start) cmd_start "$@";; stop) cmd_stop;; snapshot) cmd_snapshot "$@";; restore) cmd_restore "$@";; reset) cmd_reset "$@";;
    status) cmd_status;; env) cmd_env;; test) cmd_test "$@";; ssh) cmd_ssh "$@";; dc-policy) cmd_dc_policy "$@";;
    vnc) cmd_vnc "$@";; w10) cmd_w10 "$@";; help|-h|--help) cmd_help;; *) cmd_help; exit 2;;
  esac
}
main "$@"
