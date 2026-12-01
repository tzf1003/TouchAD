; TouchAD 安装包的附加步骤（mygo.config.ts → windows.installerInclude，#71）。
;
; 目的：Windows 10 可能没有 WebView2 运行时（Windows 11 自带）。安装结束时检测一次，缺失就明确告知并给出安装入口，
; 而不是装完后用户双击没有反应。应用自己启动时还会再检测一次并弹原生提示（internal/platform/webview.go），
; 所以这里只是「尽早告知」，不是唯一防线，也不阻止安装完成（安装后再装运行时即可）。
;
; 为什么不在安装包里捆绑 Evergreen 引导程序：见 ARCHITECTURE.md §12.4。
;
; 判定标准与应用不同：这里只读 Stable 通道的 pv（微软文档的检测方法）；应用（MyGo）读 4 个通道记录的安装目录并检查磁盘文件，
; 更严格。注册表有残留登记而文件已删时，这里认为「有」、应用认为「无」——应用启动时的检测是定论，见 ARCHITECTURE.md §12.4。
;
; 静默安装（/S）不弹窗、不影响退出码；检测结果只写进安装日志（DetailPrint）。
; 本文件必须是带 BOM 的 UTF-8（Unicode true 的 NSIS 才能正确读中文），archtest 会检查。

!include "LogicLib.nsh"

!define TOUCHAD_WV2_CLIENT_KEY 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
!define TOUCHAD_WV2_URL 'https://go.microsoft.com/fwlink/p/?LinkId=2124703'

; 读 Evergreen 运行时的版本号（EdgeUpdate 的 Clients 项里的 pv）：
; 按 32 位视图（WOW64 上落在 WOW6432Node，WebView2 在 64 位系统上的安装位置）→ 64 位视图 → 当前用户（按用户安装）的顺序。
; 结果放进 $0：非空且不是 "0.0.0.0" 才算存在。
!macro TouchADWebView2Version
  SetRegView 32
  ReadRegStr $0 HKLM "${TOUCHAD_WV2_CLIENT_KEY}" "pv"
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    SetRegView 64
    ReadRegStr $0 HKLM "${TOUCHAD_WV2_CLIENT_KEY}" "pv"
  ${EndIf}
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    ReadRegStr $0 HKCU "${TOUCHAD_WV2_CLIENT_KEY}" "pv"
  ${EndIf}
  SetRegView 32
!macroend

!macro customInstall
  Push $0
  Push $1
  !insertmacro TouchADWebView2Version
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    DetailPrint "WebView2 Runtime: NOT FOUND"
    IfSilent touchad_wv2_done
    ; 界面语言：主语言 ID 0x04 = 中文，其余用英文。
    System::Call 'kernel32::GetUserDefaultUILanguage() i .r1'
    IntOp $1 $1 & 0xFF
    ${If} $1 = 4
      MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON1 "TouchAD 已安装，但这台电脑缺少 Microsoft Edge WebView2 运行时，TouchAD 在安装它之前无法启动。$\r$\n$\r$\nWindows 11 与较新的 Windows 10 已自带。是否现在打开下载页面（在线安装程序，几 MB）？$\r$\n$\r$\n无法联网的电脑可从 https://developer.microsoft.com/microsoft-edge/webview2/ 下载离线安装包。" IDNO touchad_wv2_done
    ${Else}
      MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON1 "TouchAD is installed, but this computer is missing the Microsoft Edge WebView2 Runtime, and TouchAD cannot start until it is installed.$\r$\n$\r$\nWindows 11 and recent Windows 10 builds include it. Open the download page now (online installer, a few MB)?$\r$\n$\r$\nFor computers without internet, get the offline installer from https://developer.microsoft.com/microsoft-edge/webview2/" IDNO touchad_wv2_done
    ${EndIf}
    ExecShell "open" "${TOUCHAD_WV2_URL}"
  ${Else}
    DetailPrint "WebView2 Runtime: $0"
  ${EndIf}
  touchad_wv2_done:
  Pop $1
  Pop $0
!macroend
