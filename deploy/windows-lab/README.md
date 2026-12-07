# 本机 Windows 域实验环境（winlab）

> 隔离实验环境，仅用于 TouchAD 的开发与实机验证（#51）。**不是**生产环境的样板，也不要接到任何真实网络。

在 Linux KVM 主机上用 libvirt/QEMU 一键搭建两台 Windows Server 2022 **评估版** 虚拟机：

| 虚拟机 | 主机名 | 地址 | 角色 |
| --- | --- | --- | --- |
| `winlab-dc` | `WLDC1.win.touchad.test` | `192.168.77.10` | Server Core；AD DS + DNS + 带自建 CA 证书的 LDAPS/GC 3269 + WinRM(5985/5986) + OpenSSH |
| `winlab-ws` | `WLWS1.win.touchad.test` | `192.168.77.20` | Server Core；已加域（`OU=Workstations,OU=Corp`）+ WinRM + OpenSSH + SMB 共享 `labshare` |

域 `win.touchad.test`（NetBIOS `WINLAB`，Realm `WIN.TOUCHAD.TEST`，基 DN `DC=win,DC=touchad,DC=test`）。

为什么是 libvirt 而不是 Vagrant/裸 QEMU：libvirt 自带「隔离网络 + 快照 + 串口日志」，宿主能直接按 IP 访问虚拟机（测试程序不用做端口转发），`virsh` 脚本幂等好写；Vagrant 的 Windows box 多为第三方镜像，来源与许可不如直接用微软评估版 ISO 清楚。

## 快速开始

```sh
cd deploy/windows-lab
./winlab.sh setup-host --yes      # 一次：装 libvirt/QEMU、加 libvirt 组（需 sudo；重新登录后生效）
./winlab.sh up                    # 下载并校验 ISO → 装域控 → 装成员机并加域 → 做 clean 快照
eval "$(./winlab.sh env)"         # 或直接：./winlab.sh test
go test -count=1 -tags winlab -v ./internal/protocol/ldapx/ -run Winlab
./winlab.sh dc-policy sign        # 切到「要求 LDAP 签名」再跑一遍（default|sign|strict，见下）
./winlab.sh reset                 # 还原到 clean 快照（约 40 秒）
./winlab.sh down                  # 销毁虚拟机、磁盘、快照、网络与口令（--purge 连 ISO 缓存）
```

所有命令幂等：`up` 在中途失败后重跑会接着做；`down` 对已销毁的环境也成功（前提是 `$WINLAB_HOME` 里还有标记文件，见下）；`reset` 总是回到同一个干净状态。`./winlab.sh help` 列出全部命令（`setup-host|fetch|up|down|start|stop|snapshot|restore|reset|status|env|test|ssh|dc-policy|vnc|w10|help`）。

## 资源与耗时（实测：i5-8300H 8 线程 / 13.5 GB 内存 / SSD，宿主同时在跑其他负载）

- 内存：域控 2048 MB + 成员机 1536 MB = **3584 MB**，脚本拒绝超过 **4096 MB** 的配置（`WINLAB_DC_MEM_MB`、`WINLAB_MEMBER_MEM_MB` 可调，`preflight` 会检查宿主可用内存，不足就拒绝；`WINLAB_FORCE=1` 强行上会换页）。每台 2 vCPU。
- 磁盘：每台 40 GB 稀疏 qcow2，装完实占约 6 GB（共约 12 GB）；ISO 缓存约 5 GB；`$WINLAB_HOME`（默认 `~/.local/share/touchad-winlab`）建议留 ≥ 40 GB。
- 首次搭建：域控（无人值守安装 + 升级为域控制器 + 证书/种子数据）约 25 分钟；成员机（安装 + 加域）约 5.5 分钟，两台可并行不可行（内存），所以顺序执行；`up` 全程另含快照约 3 分钟。ISO 下载约 5 GB（实测 ~5 MB/s，约 17 分钟，一次性）。
- 还原：`reset` 把两台还原到 `clean` 快照并等到可用，实测 **40 秒**（还原本身 1 秒；LDAPS 在 28 秒后可达，成员机 WinRM 39 秒）。
- 网络：libvirt 隔离网络 `touchad-winlab`（网桥 `virbr-winlab`，宿主 `192.168.77.1/24`），**无 DHCP、无网关、无 NAT、不接外网**；虚拟机无法访问互联网，也不改宿主 DNS。

## 凭据与产物都不进仓库

- 所有口令（域管理员、`alice` 等测试用户）与 SSH 密钥在首次 `up` 时**随机生成**，只存在 `$WINLAB_HOME/secrets/`（0600），`./winlab.sh env` 读取后导出为环境变量；`down` 时一并删除。不使用公开的固定口令。
- 脚本开头 `umask 077`。渲染无人值守文件时要把口令写进暂存文件（`$WINLAB_HOME/cfg/<角色>/autounattend.xml`、`config.json`）和配置光盘：目录 0700、文件 0600（光盘另用 ACL 只给 `libvirt-qemu` 读），**暂存目录在光盘生成后立刻删，光盘在安装成功、失败或 Ctrl-C 时都会删除**（`trap EXIT`）；口令不出现在任何命令行参数里（模板替换走环境变量 + `awk`，不用 `sed -e`）。中断后再 `up` 会重新生成一份光盘接着装。口令只会留在 `secrets/`（0600）与客机内部。
- 串口日志 `logs/*.serial.log` 为 0600（另给 `libvirt-qemu` 读写 ACL），内容是配置进度，不含口令。
- **`down` 的安全检查**（libvirt 虚拟机与网络按固定名字全局生效，所以必须先证明它们属于这个实验目录；任何一步不过都报错非零退出，且此前不删除任何文件）：① 不论目录是否存在，都必须先找到 `$WINLAB_HOME/.touchad-winlab` 标记文件（由 `up`/`setup-host` 创建），找不到就报错退出；`WINLAB_HOME` 指向 `/` 或 `$HOME` 时拒绝；② `WINLAB_HOME` 显式设成空串直接报错，不回落默认目录；③ 拒绝以 root/`sudo` 运行（sudo 会丢环境变量、换 `$HOME`）：加入 libvirt 组后用普通用户直接运行；④ 先用 `virsh list --all --name` 探活 libvirt：连不上（libvirtd 没运行、不在 libvirt 组）就报错退出，不会把「查不到」当成「不存在」而去删磁盘与口令；⑤ 要清理的目录（`disks/`、`cfg/`、`logs/`、`secrets/`、`out/`，`--purge` 另加 `iso/`）解析符号链接后都必须位于 `$WINLAB_HOME` 内，否则拒绝；⑥ 销毁前用 `virsh domblklist --details` 核对域控、成员机与 `winlab-w10` 各自的 `device=disk` 磁盘：路径解析后（`..` 与符号链接都展开）都在 `$WINLAB_HOME` 下，且至少一块在 `disks/`；光盘（`device=cdrom`，例如用 `WINLAB_ISO` 时挂在域控上的安装光盘）不参与核对；读不出磁盘列表或不符就报错退出，三台都核对完才开始销毁；⑦ 网络只在网桥/网段与本脚本一致且无 forward/dhcp 时才销毁，配置或网络列表读不出同样报错退出；取消定义失败也报错退出，此前不删任何磁盘或密钥文件。`down` 同时销毁 `winlab-w10`。这些检查有 mock 测试 `test/down_test.sh`（假 `virsh`/`id`，CI 的「winlab down 归属检查」步骤里跑）。
- ISO、qcow2、MSI、日志不入库（见本目录 `.gitignore`）。仓库里只有脚本、`guest/` 下的无人值守模板与来宾脚本。
- 来宾只开放：LDAP/LDAPS/GC、Kerberos、DNS、SMB、WinRM(5985 仅 Kerberos/NTLM 消息级加密，不开 Basic；5986 HTTPS 用实验室 CA 证书)、OpenSSH（仅公钥，密钥由脚本生成，用于宿主→来宾的编排）。

## 软件来源与校验

| 内容 | 来源 | 校验 |
| --- | --- | --- |
| Windows Server 2022 评估版 ISO（英文，build 20348.169，180 天） | 微软评估中心，`https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&culture=en-us&country=US`（重定向到 `software-static.download.prss.microsoft.com`） | SHA-256 `3e4fa6d8507b554856fc9ca6079cc402df11a8b79344871669f0251535255325`（写死在 `winlab.sh`；校验不符就拒绝使用，不继续） |
| Windows 10 企业评估版 ISO（英文，19045 / 22H2 旧版，仅 `w10` 复现 #12 用） | 微软评估中心，`https://go.microsoft.com/fwlink/p/?LinkID=2208844&clcid=0x409&culture=en-us&country=US` | SHA-256 `ef7312733a9f5d7d51cfa04ac497671995674ca5e1058d5164d6028f0938d668`（`WINLAB_W10_ISO_SHA256` 可覆盖） |
| Win32-OpenSSH 10.0.0.0p2-Preview MSI | `https://github.com/PowerShell/Win32-OpenSSH/releases/download/10.0.0.0p2-Preview/OpenSSH-Win64-v10.0.0.0.msi` | SHA-256 `ddec9c53864280759cf9f74791cefd387100e3946aa849a1c138a4ed1b96b7d9` |

微软会不定期重发评估 ISO，重发后校验和会变：脚本会明确报错，确认新 ISO 来源可信后用 `WINLAB_ISO_SHA256=<新值>` 覆盖，再把新值更新进脚本。映像按**名称**选（`Windows Server 2022 SERVERSTANDARDCORE`），不依赖下标。可用 `WINLAB_ISO=/path/to.iso` 改用本地已下载的 ISO。

## 评估版许可与使用边界

- 评估版 180 天后会反复自动关机且无法激活；到期执行 `./winlab.sh down && ./winlab.sh up` 重建（来宾脚本不碰激活）。评估版仅限评估/测试，**禁止用于生产**；ISO 与镜像不得分发、不入库。
- 本环境只准用于本机隔离网络里的 TouchAD 开发验证。测试口令与种子数据没有任何真实含义。

## 种子数据

`OU=Corp`（`Users`、`Servers`、`Workstations`、`Groups`）；用户 `alice`、`bob`、`svc-ldap`、`svc-http`（SPN `http/web.win.touchad.test`）、`locked`（已禁用）；组 `IT-Admins`（bob）、`Developers`（alice、bob）、`HelpDesk`（svc-ldap）；计算机 `WS01`、`SRV01`；GPO `WinLab-Baseline`（SYSVOL 里有 `GPT.INI`，链接到 `OU=Corp`）；ACL 委派：`HelpDesk` 对 `OU=Users` 有「重置密码」，`IT-Admins` 对 `OU=Workstations` 有完全控制。成员机本地 `Administrators` 含 `IT-Admins`（`Domain Admins` 默认也在）；共享 `\\WLWS1\labshare`（`IT-Admins` 完全控制、`Developers` 只读）。

## 域控策略开关（对应 ARCHITECTURE.md §6.1/§6.2）

`./winlab.sh dc-policy default|sign|strict` 改域控的 `NTDS\Parameters`：

| 策略 | `LDAPServerIntegrity` | `LdapEnforceChannelBinding` | 用途 |
| --- | --- | --- | --- |
| `default` | 未设置（系统默认：协商签名） | 未设置（不强制） | 默认行为；此时明文简单绑定能成功，所以客户端必须自己拒绝 |
| `sign` | 2（要求签名） | 0 | 明文上不能做简单绑定（result code 8） |
| `strict` | 2 | 2（始终要求通道绑定） | 验证 Kerberos 带 `tls-server-end-point` 通道绑定后仍能绑定（#21；此前无通道绑定时被 `80090346` 拒绝） |

快照在 `default` 下制作；`reset` 之后回到 `default`。测试用 `TOUCHAD_WINLAB_POLICY=default|sign|strict` 告诉用例当前策略，用例据此断言。

## Windows 10 缺少 WebView2 的复现（#12、#71）

`./winlab.sh w10 up`：另起一台 `winlab-w10`（默认 3 GB 内存，`WINLAB_W10_MEM_MB` 可调；不加域、不进快照），无人值守装 Windows 10 企业评估版，只接隔离网络（无外网，所以 WebView2 不会被自动装上）。自动登录后脚本从 CI 产物（`gh run download`，默认取 master 最近一次成功的 CI，`WINLAB_TOUCHAD_BRANCH=<分支>` 改取该分支；或 `WINLAB_TOUCHAD_DIR` 指向已下载目录）取 `TouchAD.exe` 与 NSIS 安装包，依次跑三个场景并把结果经串口写进 `logs/winlab-w10.serial.log`，宿主在对话框出现时截图到 `out/w10-*.png`、再发按键让它退出（`w10 shot|log|down`）。约 15 分钟。

**修复前（#12，master 的 CI 产物）：** 直接运行 `TouchAD.exe`，进程立即退出，退出码 2，**屏幕上没有任何窗口或对话框**（GUI 子系统，stderr 用户看不到），stderr 是 `panic: mygo: cannot create window: mygo: the Microsoft Edge WebView2 Runtime is not installed; ...`（`mygo/window.go:689`）；NSIS `/S` 静默安装退出码 0 且不装运行时。

**修复后（#71，本分支的 CI 产物，Win10 Enterprise Evaluation 22H2 build 19045）：**

- 干净的 Win10 22H2 没有 WebView2（`EdgeUpdate\Clients\{F3017226-…}` 三处注册表、`EdgeWebView` 目录均不存在，有新版 Chromium Edge 浏览器，但它不是 WebView2 运行时，检测同样判为缺失）。
- `TouchAD.exe --webview-check out.json`：写 `{"arch":"amd64","os":"windows","webview":false}`，退出码 3，不弹窗。
- 直接运行 `TouchAD.exe`：弹出原生对话框「TouchAD cannot start / The Microsoft Edge WebView2 Runtime is missing」（系统为英文界面，所以是英文；中文界面显示中文），含在线引导程序与离线安装页链接，按钮「Open download page / Exit」（`evidence/w10-startup-dialog.png`）。选 Exit 或 Esc 后进程以**退出码 3** 结束（`evidence/w10-exit-code-3.png`，PowerShell `$p.ExitCode`），stderr 只有一行 `TouchAD: the Microsoft Edge WebView2 Runtime is missing; install it from https://go.microsoft.com/fwlink/p/?LinkId=2124703 and try again`，**没有 panic**。
- NSIS 安装包 `/S` 静默安装：退出码 0，不弹窗，运行时仍不存在（静默安装只在安装日志里记一行，行为不变）。
- NSIS 安装包交互安装：安装步骤结束处弹出警告框，说明缺少 WebView2（背景里安装日志为 `WebView2 Runtime: NOT FOUND`，`evidence/w10-installer-prompt.png`）；选「是」打开下载页（隔离网络里 Edge 显示「无法访问此页面」，`evidence/w10-installer-open-download.png`），关掉浏览器后安装继续走到「Completing TouchAD Setup」页，不被拦截（这一页没有截图）。选「否」的分支**没有在实机上操作过**，只由脚本逻辑（`IDNO` 跳过 `ExecShell`）保证。
- 复现脚本的局限：宿主用 `virsh send-key` 盲发按键，对话框偶尔拿不到键盘焦点（被控制台窗口挡住），上面的截图与退出码是在虚拟机里手工 Alt+Tab 到对话框后补拍的；`guest/webview2-check.ps1` 会在 25 秒内没退出时用 SendKeys 兜底并如实记录。`cmd` 里用 `%errorlevel%` 取退出码不可靠（`cmd /c` 在解析时展开），请用 PowerShell 的 `$p.ExitCode`。

## 集成测试（不进 CI）

`internal/protocol/ldapx/winlab_test.go`（`//go:build winlab`，没设 `TOUCHAD_WINLAB` 就跳过）覆盖：LDAPS 简单绑定与种子数据读取、StartTLS、证书校验诊断（未知颁发者 / 主机名不符 / IP SAN / SkipVerify）、GC 3268/3269、错误口令与锁定账户、**明文简单绑定默认拒绝（代理上 0 次 BindRequest）**、显式允许明文后在 `sign`/`strict` 下的 `strongerAuthRequired`、StartTLS 失败不回退、Kerberos over LDAPS/StartTLS/GC 3269、GPO 与 ACL（`nTSecurityDescriptor`）读取。服务层同样有 `winlab` 测试：`internal/service/directory/winlab_test.go`（#15 读取/分页/解码/敏感屏蔽/Kerberos，#16 树/过滤器/游标/GC，#17 写操作 Guard/确认/审计/只读与到期/systemFlags 改名与删除保护，#20 ACL/GPO/信任只读视图）与 `internal/service/domain/winlab_test.go`（连接测试四种形态、明文拒绝、证书固定端到端与不匹配不回退）；`winlab.sh test` 默认跑 `./internal/protocol/... ./internal/service/...`。实测输出见 #51 与对应 PR。CI 不跑它（`winlab` 标签；要 KVM 与 5 GB ISO）。

宿主→来宾的 WinRM（域管理员，经 pywinrm/NTLM，5985 与 5986 均可）与 SSH 可用 `./winlab.sh ssh dc 'whoami'` 之类手工验证，没有进 Go 测试（避免为一个手工检查引入新依赖）。

## 已知限制 / 排障

- 域控优雅关机偶尔超时，脚本会强制断电；快照是离线内部快照，不影响。
- 串口日志在 `$WINLAB_HOME/logs/<vm>.serial.log`（来宾阶段性写 `WINLAB ... READY role=...` / `ERROR`）；`./winlab.sh vnc` 给出仅 127.0.0.1 的 VNC 地址看安装界面。
- 宿主需把 Kerberos 测试的 FQDN 解析到域控：`./winlab.sh env` 里 `TOUCHAD_WINLAB_DC_HOST` 是 FQDN，`TOUCHAD_WINLAB_DC_ADDR` 是 IP；测试通过 `Endpoint.Addr` 直连 IP，不需要改宿主 DNS；只有用 MIT `kinit/ldapsearch` 做对照实验时才需要 `/etc/hosts`。
- 其他在跑的 `docker compose`（Samba 靶场）与本环境互不影响，但同时跑会争内存；脚本的 `preflight` 会据可用内存报错。
