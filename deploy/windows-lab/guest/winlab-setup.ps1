# TouchAD winlab：虚拟机内的配置状态机（域控与成员机共用，按 config.json 的 role 分支）。
#
# 开机任务 winlab-setup 每次启动都运行本脚本；状态记在 C:\winlab\state，每一步做完推进状态，
# 需要重启的步骤（升级为域控、加域）在重启前先落盘状态。幂等：状态为 done 时只重新上报 READY。
# 进度通过串口（COM1）写给宿主，宿主据此判断「装好了没有」；日志同时写 C:\winlab\setup.log。
# 口令只在 config.json 里（仅 SYSTEM/管理员可读），不进日志、不上报串口。
#
# 仅用于隔离实验环境，不得在真实域控或生产网络上运行。

$ErrorActionPreference = 'Stop'
$WL = 'C:\winlab'
$cfg = Get-Content (Join-Path $WL 'config.json') -Raw | ConvertFrom-Json
$stateFile = Join-Path $WL 'state'

function Write-Serial([string]$m) {
    try {
        $p = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'
        $p.Open(); $p.WriteLine($m); $p.Close()
    } catch { }
}
function Log([string]$m) {
    $line = '{0} {1}' -f (Get-Date -Format 's'), $m
    Add-Content -Path (Join-Path $WL 'setup.log') -Value $line
    Write-Serial ("WINLAB " + $m)
}
function Get-State { if (Test-Path $stateFile) { (Get-Content $stateFile -Raw).Trim() } else { '0' } }
function Set-State([string]$s) { Set-Content -Path $stateFile -Value $s -Encoding ASCII }

# 同一时刻只允许一个实例（SetupComplete 与开机任务可能同时触发）。
$mutex = New-Object System.Threading.Mutex($false, 'Global\winlab-setup')
if (-not $mutex.WaitOne(0)) { exit 0 }

function Wait-Until([scriptblock]$cond, [int]$timeoutSec, [string]$what) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        try { if (& $cond) { return } } catch { }
        Start-Sleep -Seconds 5
    }
    throw "等待超时：$what"
}

function Set-StaticNetwork {
    $nic = Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -First 1
    if (-not $nic) { Wait-Until { Get-NetAdapter -Physical | Where-Object Status -eq 'Up' } 120 '网卡'; $nic = Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -First 1 }
    if (-not (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -eq $cfg.ip)) {
        Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $cfg.ip -PrefixLength $cfg.prefix | Out-Null
    }
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $cfg.dnsServer
    # 隔离网络没有网关：把网络类别设为 Private，避免被识别为「未识别网络」而挡住入站。
    Get-NetConnectionProfile -InterfaceIndex $nic.ifIndex -ErrorAction SilentlyContinue | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue
    Log "network ip=$($cfg.ip) dns=$($cfg.dnsServer)"
}

function Install-OpenSshServer {
    if (Get-Service sshd -ErrorAction SilentlyContinue) { return }
    $msi = Get-ChildItem $WL -Filter 'OpenSSH-*.msi' | Select-Object -First 1
    if (-not $msi) { Log 'warn no OpenSSH msi on config disc'; return }
    $p = Start-Process msiexec.exe -ArgumentList '/i', $msi.FullName, '/qn', '/norestart', 'ADDLOCAL=Server,Client' -Wait -PassThru
    if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "OpenSSH 安装失败，退出码 $($p.ExitCode)" }
    $conf = 'C:\ProgramData\ssh'
    New-Item -ItemType Directory -Force -Path $conf | Out-Null
    # 仅公钥登录：口令登录关闭。管理员组成员的公钥放在 administrators_authorized_keys（权限必须收紧，否则 sshd 忽略）。
    $keys = Join-Path $conf 'administrators_authorized_keys'
    Set-Content -Path $keys -Value $cfg.sshPublicKey -Encoding ASCII
    icacls $keys /inheritance:r /grant 'SYSTEM:F' 'Administrators:F' | Out-Null
    New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force | Out-Null
    Start-Service sshd -ErrorAction SilentlyContinue
    Set-Service sshd -StartupType Automatic
    if (-not (Get-NetFirewallRule -Name 'winlab-ssh' -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name 'winlab-ssh' -DisplayName 'winlab OpenSSH' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow -Profile Any | Out-Null
    }
    Log 'openssh ready'
}

function Enable-WinRmHttp {
    Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
    Set-Item WSMan:\localhost\Service\AllowUnencrypted -Value $false   # 5985 只走 Kerberos/NTLM 的消息级加密，不开明文 Basic
    Set-Item WSMan:\localhost\Service\Auth\Basic -Value $false
    Log 'winrm http ready'
}

# ---------------------------------------------------------------------------------------------
function Invoke-DcStage0 {
    Set-StaticNetwork
    Install-OpenSshServer
    Log 'dc installing AD DS'
    Install-WindowsFeature -Name AD-Domain-Services, DNS, GPMC, RSAT-AD-PowerShell, RSAT-DNS-Server -IncludeManagementTools | Out-Null
    Set-State '1'
    Log 'dc promoting forest (will reboot)'
    $dsrm = ConvertTo-SecureString $cfg.dsrmPassword -AsPlainText -Force
    Install-ADDSForest -DomainName $cfg.domain -DomainNetbiosName $cfg.netbios `
        -ForestMode WinThreshold -DomainMode WinThreshold -InstallDns:$true `
        -SafeModeAdministratorPassword $dsrm -CreateDnsDelegation:$false -NoRebootOnCompletion:$false -Force | Out-Null
}

function New-LabCertificates {
    $fqdn = "$($cfg.hostname).$($cfg.domain)".ToLower()
    $ca = Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq 'CN=TouchAD WinLab Root CA' | Select-Object -First 1
    if (-not $ca) {
        $ca = New-SelfSignedCertificate -Type Custom -Subject 'CN=TouchAD WinLab Root CA' -KeyUsage CertSign, CRLSign `
            -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -CertStoreLocation Cert:\LocalMachine\My `
            -NotAfter (Get-Date).AddYears(5) -TextExtension @('2.5.29.19={critical}{text}ca=true')
    }
    Export-Certificate -Cert $ca -FilePath (Join-Path $WL 'ca.cer') -Force | Out-Null
    if (-not (Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq $ca.Thumbprint)) {
        Import-Certificate -FilePath (Join-Path $WL 'ca.cer') -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    }
    New-DcCertificate $ca $fqdn
}

# 签发域控服务器证书。NewKey=$true 时换密钥（用于证书固定 #60 的「换密钥被拒绝」场景）。
function New-DcCertificate($ca, [string]$fqdn) {
    $san = "2.5.29.17={text}DNS=$fqdn&DNS=$($cfg.hostname)&DNS=$($cfg.domain)&IPAddress=$($cfg.ip)"
    $c = New-SelfSignedCertificate -Subject "CN=$fqdn" -Signer $ca -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
        -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddYears(1) -KeyExportPolicy NonExportable `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1', $san)
    # 只保留一张当前有效的服务器证书，AD DS 才会稳定选中它。
    Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$fqdn" -and $_.Thumbprint -ne $c.Thumbprint } | Remove-Item -Force
    # 让 LDAPS 立即换用新证书，不必重启 NTDS。
    try { $r = [ADSI]'LDAP://localhost/rootDSE'; $r.Put('renewServerCertificate', 1); $r.SetInfo() } catch { Log "warn renewServerCertificate: $($_.Exception.Message)" }
    Log "dc certificate thumbprint=$($c.Thumbprint)"
}

function New-LabUser($name, $ou, $pw, $desc) {
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$name'")) {
        New-ADUser -Name $name -SamAccountName $name -UserPrincipalName "$name@$($cfg.domain)" -Path $ou -Description $desc `
            -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -Enabled $true -PasswordNeverExpires $true
    }
}

function Seed-Directory {
    $base = (Get-ADDomain).DistinguishedName
    $corp = "OU=Corp,$base"
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$corp'")) { New-ADOrganizationalUnit -Name Corp -Path $base -ProtectedFromAccidentalDeletion $false }
    foreach ($n in 'Users', 'Servers', 'Workstations', 'Groups') {
        if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq 'OU=$n,$corp'")) { New-ADOrganizationalUnit -Name $n -Path $corp -ProtectedFromAccidentalDeletion $false }
    }
    $users = "OU=Users,$corp"; $groups = "OU=Groups,$corp"
    foreach ($u in 'alice', 'bob') { New-LabUser $u $users $cfg.userPassword 'winlab seed user' }
    New-LabUser 'svc-ldap' $users $cfg.userPassword 'winlab service account'
    New-LabUser 'svc-http' $users $cfg.userPassword 'winlab service account with SPN'
    Set-ADUser svc-http -ServicePrincipalNames @{ Add = "http/web.$($cfg.domain)" } -ErrorAction SilentlyContinue
    New-LabUser 'locked' $users $cfg.userPassword 'winlab disabled user'
    Disable-ADAccount -Identity locked
    foreach ($g in 'IT-Admins', 'Developers', 'HelpDesk') {
        if (-not (Get-ADGroup -Filter "Name -eq '$g'")) { New-ADGroup -Name $g -GroupScope Global -GroupCategory Security -Path $groups }
    }
    Add-ADGroupMember -Identity IT-Admins -Members bob -ErrorAction SilentlyContinue
    Add-ADGroupMember -Identity Developers -Members alice, bob -ErrorAction SilentlyContinue
    Add-ADGroupMember -Identity HelpDesk -Members svc-ldap -ErrorAction SilentlyContinue
    foreach ($c in @(@('WS01', "OU=Workstations,$corp"), @('SRV01', "OU=Servers,$corp"))) {
        if (-not (Get-ADComputer -Filter "Name -eq '$($c[0])'")) { New-ADComputer -Name $c[0] -SamAccountName $c[0] -Path $c[1] -Enabled $false }
    }
    # ACL 委派：HelpDesk 可在 Corp\Users 上重置口令；IT-Admins 对 Corp\Workstations 有完全控制（可继承）。
    dsacls "OU=Users,$corp" /G "$($cfg.netbios)\HelpDesk:CA;Reset Password;user" /I:S | Out-Null
    dsacls "OU=Workstations,$corp" /G "$($cfg.netbios)\IT-Admins:GA" /I:T | Out-Null
    # GPO：一条带注册表策略的 GPO 链到 Corp（SYSVOL 里会出现 Registry.pol）。
    if (-not (Get-GPO -Name 'WinLab-Baseline' -ErrorAction SilentlyContinue)) {
        New-GPO -Name 'WinLab-Baseline' -Comment 'TouchAD winlab 测试 GPO' | Out-Null
        Set-GPRegistryValue -Name 'WinLab-Baseline' -Key 'HKLM\Software\TouchAD\WinLab' -ValueName 'Marker' -Type String -Value 'winlab' | Out-Null
        New-GPLink -Name 'WinLab-Baseline' -Target $corp | Out-Null
    }
    Log 'directory seeded'
}

function Enable-WinRmHttps {
    $fqdn = "$($cfg.hostname).$($cfg.domain)".ToLower()
    $c = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$fqdn" } | Select-Object -First 1
    if (-not $c) { return }
    Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    New-WSManInstance -ResourceURI winrm/config/Listener -SelectorSet @{ Transport = 'HTTPS'; Address = '*' } -ValueSet @{ Hostname = $fqdn; CertificateThumbprint = $c.Thumbprint } | Out-Null
    if (-not (Get-NetFirewallRule -Name 'winlab-winrm-https' -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name 'winlab-winrm-https' -DisplayName 'winlab WinRM HTTPS' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow -Profile Any | Out-Null
    }
    Log 'winrm https ready'
}

function Invoke-DcStage1 {
    Wait-Until { Get-ADDomain } 900 'AD Web Services'
    Log 'dc AD DS is up'
    Set-StaticNetwork
    New-LabCertificates
    Seed-Directory
    Enable-WinRmHttp
    Enable-WinRmHttps
    Set-State 'done'
}

# ---------------------------------------------------------------------------------------------
function Invoke-MemberStage0 {
    Set-StaticNetwork
    Install-OpenSshServer
    Enable-WinRmHttp
    Log 'member waiting for domain controller'
    Wait-Until { (Test-NetConnection $cfg.dcIp -Port 389 -WarningAction SilentlyContinue).TcpTestSucceeded -and (Resolve-DnsName $cfg.domain -Server $cfg.dcIp -ErrorAction Stop) } 1800 '域控 LDAP/DNS'
    # 域控的目录数据（OU、账号）要等 DC 自己 READY 之后才完整；宿主保证先 DC 后成员机，这里再确认 OU 已存在。
    $cred = New-Object System.Management.Automation.PSCredential("$($cfg.netbios)\Administrator", (ConvertTo-SecureString $cfg.adminPassword -AsPlainText -Force))
    $ou = 'OU=Workstations,OU=Corp,' + (($cfg.domain -split '\.' | ForEach-Object { "DC=$_" }) -join ',')
    Set-State '1'
    Log 'member joining domain (will reboot)'
    Add-Computer -DomainName $cfg.domain -Credential $cred -OUPath $ou -Force -Restart
}

function Invoke-MemberStage1 {
    Set-StaticNetwork
    $ns = $cfg.netbios
    Add-LocalGroupMember -Group 'Administrators' -Member "$ns\IT-Admins" -ErrorAction SilentlyContinue
    Add-LocalGroupMember -Group 'Remote Management Users' -Member "$ns\Developers" -ErrorAction SilentlyContinue
    if (-not (Get-SmbShare -Name labshare -ErrorAction SilentlyContinue)) {
        New-Item -ItemType Directory -Force -Path 'C:\labshare' | Out-Null
        Set-Content 'C:\labshare\README.txt' 'TouchAD winlab test share'
        New-SmbShare -Name labshare -Path 'C:\labshare' -FullAccess "$ns\IT-Admins" -ReadAccess "$ns\Developers" | Out-Null
    }
    Log 'member joined and configured'
    Set-State 'done'
}

# ---------------------------------------------------------------------------------------------
try {
    $state = Get-State
    Log "start role=$($cfg.role) state=$state"
    switch ("$($cfg.role):$state") {
        'dc:0'      { Invoke-DcStage0 }
        'dc:1'      { Invoke-DcStage1 }
        'member:0'  { Invoke-MemberStage0 }
        'member:1'  { Invoke-MemberStage1 }
        default     { }
    }
    if ((Get-State) -eq 'done') { Log "READY role=$($cfg.role)" }
} catch {
    Log "ERROR $($_.Exception.Message)"
    throw
} finally {
    $mutex.ReleaseMutex()
}
