#Requires -RunAsAdministrator
<#
  CI 的 Windows 本机靶机（#23）：在 GitHub Actions `windows-latest` 上把本机变成 WinRM（HTTP 5985 + HTTPS 5986）与
  OpenSSH Server 的测试靶机，配一个测试专用本地管理员账号。供 `-tags winhost` 的集成测试对 localhost 使用。
  只用于一次性的 CI runner / 隔离测试机：会新建本地管理员账号、改 WinRM 服务配置，不要在个人或生产机器上运行。

  输出（在 CI 里写入 $env:GITHUB_ENV 且口令已 add-mask；不在 CI 里则全部打印到控制台——包括测试账号口令，所以别在被录屏/记录的终端里跑）：
    TOUCHAD_WINHOST=1, TOUCHAD_WINHOST_USER, TOUCHAD_WINHOST_PASSWORD（已 add-mask）,
    TOUCHAD_WINHOST_CERT_PEM（WinRM HTTPS 自签证书，PEM 文件路径）, TOUCHAD_WINHOST_SSH_HOSTKEY（sshd ed25519 公钥文件路径）
  runner 的限制：不能重启（所以不能建域控）、非域成员（没有 Kerberos/GPO/域账号）——这些用例放在本机域实验环境（-tags winlab）。
#>
param(
  [string]$OutDir = $(if ($env:RUNNER_TEMP) { Join-Path $env:RUNNER_TEMP 'touchad-winhost' } else { Join-Path $env:TEMP 'touchad-winhost' }),
  [string]$UserName = 'touchad-ci'
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# --- 测试专用本地管理员（随机口令，仅存在于本次 job）---
$chars = [char[]]('abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789')
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$buf = New-Object byte[] 24
$rng.GetBytes($buf)
$password = 'Tc1!' + (-join ($buf | ForEach-Object { $chars[$_ % $chars.Length] }))
if ($env:GITHUB_ENV) { Write-Host "::add-mask::$password" }
$secure = ConvertTo-SecureString $password -AsPlainText -Force
if (Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue) {
  Set-LocalUser -Name $UserName -Password $secure
} else {
  New-LocalUser -Name $UserName -Password $secure -PasswordNeverExpires -AccountNeverExpires -Description 'TouchAD CI test account' | Out-Null
}
if (-not (Get-LocalGroupMember -Group 'Administrators' -Member $UserName -ErrorAction SilentlyContinue)) {
  Add-LocalGroupMember -Group 'Administrators' -Member $UserName
}
# 本地账号经网络登录默认只拿到过滤后的令牌；测试要用管理员权限
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name LocalAccountTokenFilterPolicy -Value 1 -Type DWord

# --- WinRM：HTTP 5985（NTLM 消息级加密，保持默认 AllowUnencrypted=false）+ HTTPS 5986（自签证书）---
Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
Set-Item WSMan:\localhost\Service\AllowUnencrypted -Value $false
Set-Item WSMan:\localhost\Service\Auth\Basic -Value $true   # Basic 只会在 HTTPS 上被客户端使用；HTTP 上服务端因 AllowUnencrypted=false 拒绝
Set-Item WSMan:\localhost\MaxTimeoutms -Value 600000

$cert = New-SelfSignedCertificate -DnsName 'localhost' -CertStoreLocation 'Cert:\LocalMachine\My' `
  -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddDays(3)
Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | Remove-Item -Recurse -Force
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address '*' -CertificateThumbPrint $cert.Thumbprint -Force | Out-Null
New-NetFirewallRule -DisplayName 'TouchAD CI WinRM HTTPS' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow -ErrorAction SilentlyContinue | Out-Null
$certPem = Join-Path $OutDir 'winrm-https.pem'
$b64 = [Convert]::ToBase64String($cert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
Set-Content -Path $certPem -Value "-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----" -Encoding ascii
Restart-Service WinRM

# --- OpenSSH Server（口令认证默认开启）---
if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
  $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
  Add-WindowsCapability -Online -Name $cap.Name | Out-Null
}
Set-Service sshd -StartupType Automatic
Start-Service sshd
$hostKey = 'C:\ProgramData\ssh\ssh_host_ed25519_key.pub'
if (-not (Test-Path $hostKey)) {
  & "$env:WINDIR\System32\OpenSSH\ssh-keygen.exe" -A | Out-Null
  Restart-Service sshd
}
$sshKeyOut = Join-Path $OutDir 'ssh_host_ed25519_key.pub'
Copy-Item $hostKey $sshKeyOut -Force

# --- 就绪检查 ---
Test-WSMan -ComputerName localhost | Out-Null
foreach ($p in 5985, 5986, 22) {
  if (-not (Test-NetConnection -ComputerName 127.0.0.1 -Port $p -InformationLevel Quiet)) { throw "端口 $p 未监听" }
}

$vars = [ordered]@{
  TOUCHAD_WINHOST = '1'; TOUCHAD_WINHOST_USER = $UserName; TOUCHAD_WINHOST_PASSWORD = $password
  TOUCHAD_WINHOST_CERT_PEM = $certPem; TOUCHAD_WINHOST_SSH_HOSTKEY = $sshKeyOut
}
foreach ($k in $vars.Keys) {
  if ($env:GITHUB_ENV) { Add-Content -Path $env:GITHUB_ENV -Value "$k=$($vars[$k])" }
  elseif ($k -ne 'TOUCHAD_WINHOST_PASSWORD') { Write-Host "$k=$($vars[$k])" }
}
if (-not $env:GITHUB_ENV) { Write-Host "TOUCHAD_WINHOST_PASSWORD=$password" }
Write-Host "winhost 靶机就绪：WinRM 5985/5986、OpenSSH 22，测试账号 $UserName"
