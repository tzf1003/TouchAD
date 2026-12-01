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

# 场景 1：直接运行便携可执行文件（CI 产物 windows-amd64/TouchAD.exe）。
# 预期（#71）：启动前检测到没有 WebView2 → 弹出原生对话框（宿主截图后发 Esc = 退出）→ 退出码 3、stderr 一行诊断、没有 panic。
# 首次登录动画（FirstLogonAnim）还在时桌面没就绪，等它结束再启动，保证截图里是真实桌面
for ($n = 0; $n -lt 90 -and (Get-Process FirstLogonAnim -ErrorAction SilentlyContinue); $n++) { Start-Sleep -Seconds 2 }
Start-Sleep -Seconds 20
Say "desktop-ready explorer=$([bool](Get-Process explorer -ErrorAction SilentlyContinue))"
# 纯检测（不弹窗）：与启动时同一个 mygo.WebViewAvailable
$c = Start-Process 'C:\w10\TouchAD.exe' -ArgumentList '--webview-check', 'C:\w10\webview-check.json' -Wait -PassThru
Say "webview-check exitCode=$($c.ExitCode) json=$((Get-Content 'C:\w10\webview-check.json' -ErrorAction SilentlyContinue) -join '')"
$p = Start-Process 'C:\w10\TouchAD.exe' -PassThru -RedirectStandardOutput 'C:\w10\out.txt' -RedirectStandardError 'C:\w10\err.txt'
Start-Sleep -Seconds 12
$p.Refresh()
Say "scenario1 TouchAD.exe pid=$($p.Id) hasExited=$($p.HasExited) (对话框应在屏幕上)"
foreach ($w in Get-Process | Where-Object { $_.MainWindowTitle }) { Say "window process=$($w.ProcessName) title=[$($w.MainWindowTitle)]" }
Say 'scenario1-dialog (宿主随后截图并发 Esc)'
$done = $p.WaitForExit(120000)
if (-not $done) {
    # 宿主的按键没把焦点送到对话框：退而用 SendKeys，并如实标注
    Say 'scenario1 host-esc-did-not-close; falling back to SendKeys'
    (New-Object -ComObject WScript.Shell).SendKeys('{ESC}')
    $done = $p.WaitForExit(30000)
}
$p.Refresh()
Say "scenario1 TouchAD.exe finished=$done exitCode=$(if ($done) { $p.ExitCode } else { '<still-running>' })"
foreach ($f in 'out.txt', 'err.txt') { foreach ($l in (Get-Content "C:\w10\$f" -ErrorAction SilentlyContinue | Select-Object -First 10)) { Say "$f : $l" } }
Say "scenario1 panic-in-stderr=$([bool](Select-String -Path 'C:\w10\err.txt' -Pattern 'panic' -Quiet -ErrorAction SilentlyContinue))"
foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddMinutes(-3); Level = 1, 2 } -MaxEvents 8 -ErrorAction SilentlyContinue) {
    Say "eventlog $($e.ProviderName) id=$($e.Id): $(($e.Message -split "`n")[0])"
}
Say 'scenario1-done'

# 场景 2：NSIS 安装包静默安装。预期：退出码 0、不弹窗（安装日志里记一行 WebView2 缺失）、仍然不会装运行时（无外网）
Start-Sleep -Seconds 5
$i = Start-Process 'C:\w10\touchad-setup.exe' -ArgumentList '/S' -PassThru
$done = $i.WaitForExit(120000)
Say "scenario2 installer /S finished=$done exitCode=$(if ($done) { $i.ExitCode } else { '<timeout>' })"
foreach ($k in "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$guid", "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$guid") {
    $v = (Get-ItemProperty -Path $k -ErrorAction SilentlyContinue).pv
    Say "after-installer webview2-registry $k = $(if ($v) { $v } else { '<absent>' })"
}

# 场景 3：交互式安装。宿主周期性发 Enter 走完向导；结束处的 WebView2 提示框出现后宿主截图，选「否」（不打开浏览器）。
# 用 UI Automation 找含 WebView2 的对话框来发信号；找不到就超时如实记录。
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Remove-Item 'C:\Users\*\AppData\Local\Programs\TouchAD' -Recurse -Force -ErrorAction SilentlyContinue
Say 'scenario3-started 交互式安装（宿主发 Enter 走向导）'
$j = Start-Process 'C:\w10\touchad-setup.exe' -PassThru
$found = $false
for ($n = 0; $n -lt 90 -and -not $found -and -not $j.HasExited; $n++) {
    Start-Sleep -Seconds 2
    $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Text)
    foreach ($t in [System.Windows.Automation.AutomationElement]::RootElement.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)) {
        if ($t.Current.Name -like '*WebView2*') { $found = $true; Say "scenario3 msgbox-text=[$($t.Current.Name.Substring(0, [Math]::Min(80, $t.Current.Name.Length)))]"; break }
    }
}
if ($found) { Say 'scenario3-msgbox (宿主随后截图并选「否」)' } else { Say 'scenario3 msgbox-not-found' }
$null = $j.WaitForExit(60000)
Say "scenario3 installer finished=$($j.HasExited) exitCode=$(if ($j.HasExited) { $j.ExitCode } else { '<running>' })"
if (-not $j.HasExited) { Stop-Process -Id $j.Id -Force -ErrorAction SilentlyContinue }
Say 'READY'
$port.Close()
