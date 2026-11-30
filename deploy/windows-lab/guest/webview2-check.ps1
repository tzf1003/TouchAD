# #12：在「没有 WebView2 Runtime」的 Windows 10 上运行 TouchAD，记录行为。结果经串口 COM1 写回宿主（logs/winlab-w10.serial.log）。
$ErrorActionPreference = 'Continue'
$port = New-Object System.IO.Ports.SerialPort 'COM1', 115200
$port.Open()
function Say([string]$m) { $port.WriteLine("W10 $m"); Add-Content -Path 'C:\w10-check.log' -Value $m }

$cd = (Get-PSDrive -PSProvider FileSystem | Where-Object { Test-Path "$($_.Root)check.ps1" } | Select-Object -First 1).Root
$os = Get-CimInstance Win32_OperatingSystem
Say "os=$($os.Caption) version=$($os.Version) build=$($os.BuildNumber)"

# WebView2 Runtime 的安装痕迹（Evergreen 的 EdgeUpdate 客户端 GUID；32 位与 64 位视图）
$guid = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
foreach ($k in "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$guid", "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$guid", "HKCU:\Software\Microsoft\EdgeUpdate\Clients\$guid") {
    $v = (Get-ItemProperty -Path $k -ErrorAction SilentlyContinue).pv
    Say "webview2-registry $k = $(if ($v) { $v } else { '<absent>' })"
}
foreach ($d in "${env:ProgramFiles(x86)}\Microsoft\EdgeWebView", "$env:ProgramFiles\Microsoft\EdgeWebView") { Say "webview2-dir $d exists=$(Test-Path $d)" }
$edge = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Edge\BLBeacon' -ErrorAction SilentlyContinue).version
Say "edge-browser-version=$(if ($edge) { $edge } else { '<absent>' })"

New-Item -ItemType Directory -Force -Path 'C:\w10' | Out-Null
Copy-Item "$cd\TouchAD.exe", "$cd\touchad-setup.exe" 'C:\w10\' -ErrorAction Stop
Say "files: $((Get-ChildItem C:\w10 | ForEach-Object { "$($_.Name)=$($_.Length)" }) -join ' ')"

# 场景 1：直接运行便携可执行文件（CI 产物 windows-amd64/TouchAD.exe）
# 首次登录动画（FirstLogonAnim）还在时桌面没就绪，等它结束再启动，保证截图里是真实桌面
for ($n = 0; $n -lt 90 -and (Get-Process FirstLogonAnim -ErrorAction SilentlyContinue); $n++) { Start-Sleep -Seconds 2 }
Start-Sleep -Seconds 20
Say "desktop-ready explorer=$([bool](Get-Process explorer -ErrorAction SilentlyContinue))"
$p = Start-Process 'C:\w10\TouchAD.exe' -PassThru -RedirectStandardOutput 'C:\w10\out.txt' -RedirectStandardError 'C:\w10\err.txt'
Start-Sleep -Seconds 25
$p.Refresh()
Say "scenario1 TouchAD.exe pid=$($p.Id) hasExited=$($p.HasExited) exitCode=$(if ($p.HasExited) { $p.ExitCode } else { '<still-running>' })"
foreach ($f in 'out.txt', 'err.txt') { foreach ($l in (Get-Content "C:\w10\$f" -ErrorAction SilentlyContinue | Select-Object -First 10)) { Say "$f : $l" } }
foreach ($w in Get-Process | Where-Object { $_.MainWindowTitle }) { Say "window process=$($w.ProcessName) title=[$($w.MainWindowTitle)]" }
foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddMinutes(-3); Level = 1, 2 } -MaxEvents 8 -ErrorAction SilentlyContinue) {
    Say "eventlog $($e.ProviderName) id=$($e.Id): $(($e.Message -split "`n")[0])"
}
Say 'scenario1-done (窗口留在屏幕上，宿主随后截图)'

# 场景 2：NSIS 安装包静默安装（评估「安装包是否引导安装 WebView2」）；无外网，引导下载也会失败，如实记录
Start-Sleep -Seconds 40
$i = Start-Process 'C:\w10\touchad-setup.exe' -ArgumentList '/S' -PassThru
$done = $i.WaitForExit(120000)
Say "scenario2 installer /S finished=$done exitCode=$(if ($done) { $i.ExitCode } else { '<timeout>' })"
foreach ($k in "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$guid", "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$guid") {
    $v = (Get-ItemProperty -Path $k -ErrorAction SilentlyContinue).pv
    Say "after-installer webview2-registry $k = $(if ($v) { $v } else { '<absent>' })"
}
Say 'READY'
$port.Close()
