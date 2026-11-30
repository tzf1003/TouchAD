# 在 Windows 安装的 specialize 阶段以 SYSTEM 运行（由 autounattend.xml 调用）。
# 只做搬运：把配置光盘上的文件复制到 C:\winlab，登记开机任务，并写 SetupComplete.cmd 让首次启动后立即开始配置。
$ErrorActionPreference = 'Stop'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$dst = 'C:\winlab'
New-Item -ItemType Directory -Force -Path $dst | Out-Null
Copy-Item -Path (Join-Path $src '*') -Destination $dst -Recurse -Force -Exclude 'autounattend.xml'
# 光盘上的文件是只读的，复制过来要去掉只读属性（否则之后无法在线更新脚本）。
Get-ChildItem $dst -Recurse -File | ForEach-Object { $_.IsReadOnly = $false }
# 口令不留在多余的副本里：autounattend.xml 不复制；config.json 只允许 SYSTEM 与管理员读取。
icacls $dst /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null

$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\winlab\winlab-setup.ps1'
$trg = New-ScheduledTaskTrigger -AtStartup
$pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'winlab-setup' -Action $act -Trigger $trg -Principal $pri -Force | Out-Null

New-Item -ItemType Directory -Force -Path 'C:\Windows\Setup\Scripts' | Out-Null
Set-Content -Path 'C:\Windows\Setup\Scripts\SetupComplete.cmd' -Encoding ASCII -Value 'schtasks /Run /TN winlab-setup'
