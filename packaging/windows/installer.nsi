; PoliNetwork eSign's Windows installer: makensis -DVERSION=v1.2.3 -DSRC=<folder with the executables> -DOUT=<setup.exe>
; scripts/build-windows.sh runs it.
;
; It installs for the current user, without administrator rights, in %LOCALAPPDATA%\Programs\PoliNetwork eSign: the
; window (PoliNetwork eSign.exe), the signing service (esign.exe) and the uninstaller, whose presence tells the service
; that the installer manages this copy (internal/install.UninstallerName). `esign.exe setup` then registers the
; polinetwork-esign:// link and the start at login, and starts the service.
;
; The updater (internal/update) runs it as `PoliNetwork-eSign-Setup.exe /S /UPDATE`: silently, over the installed
; copy, while the service exits by itself and a window may stay open (it offers to reopen on the new version). It
; stops only the processes running from its own folder.

Unicode true
ManifestDPIAware true
RequestExecutionLevel user
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "dev"
!endif
!ifndef SRC
  !define SRC "..\..\dist\windows-amd64"
!endif
!ifndef OUT
  !define OUT "..\..\dist\PoliNetwork-eSign-Setup.exe"
!endif

!define APP "PoliNetwork eSign"
!define GUI "PoliNetwork eSign.exe"
!define SERVICE "esign.exe"
!define UNINSTALLER "Uninstall PoliNetwork eSign.exe"
; Not "PoliNetworkESign": versions up to 0.4 wrote that one, and `esign.exe setup` removes it.
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\PoliNetwork eSign"

Name "${APP}"
OutFile "${OUT}"
InstallDir "$LOCALAPPDATA\Programs\${APP}"
InstallDirRegKey HKCU "${UNINSTALL_KEY}" "InstallLocation"
BrandingText "PoliNetwork APS"

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"

!define MUI_ICON "${SRC}\icon.ico"
!define MUI_UNICON "${SRC}\icon.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\${GUI}"
!define MUI_FINISHPAGE_RUN_TEXT "Open ${APP}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Italian"

VIProductVersion "0.0.0.0"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductName" "${APP}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "CompanyName" "PoliNetwork APS"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileDescription" "${APP} installer"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "LegalCopyright" "PoliNetwork APS"

Var Update

; Stops the processes running $INSTDIR\NAME (the service's helper processes run the same file), and no other copy:
; a copy elsewhere may be signing. `esign.exe setup` stops the copy that versions up to 0.4 installed. The folder goes
; through the environment, so that no quoting in it can break the command.
!macro StopFromHere NAME
  System::Call 'Kernel32::SetEnvironmentVariable(t "PN_ESIGN_STOP", t "$INSTDIR\${NAME}")i'
  nsExec::Exec `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Get-Process -ErrorAction SilentlyContinue | Where-Object { $$_.Path -eq $$env:PN_ESIGN_STOP } | Stop-Process -Force -ErrorAction SilentlyContinue"`
  Pop $0
!macroend

; Moves a running executable aside: Windows lets a running program be renamed, not overwritten.
!macro MoveAside NAME
  Delete "$INSTDIR\${NAME}.old"
  IfFileExists "$INSTDIR\${NAME}" 0 +2
    Rename "$INSTDIR\${NAME}" "$INSTDIR\${NAME}.old"
  Delete /REBOOTOK "$INSTDIR\${NAME}.old"
!macroend

Function .onInit
  StrCpy $Update "0"
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/UPDATE" $1
  ${IfNot} ${Errors}
    StrCpy $Update "1"
  ${EndIf}
FunctionEnd

Section "Install"
  SetOutPath "$INSTDIR"
  ${If} $Update == "1"
    ; The service exits by itself a moment after starting the update; make sure, so that the new one gets the port.
    Sleep 1500
  ${EndIf}
  !insertmacro StopFromHere "${SERVICE}"
  !insertmacro MoveAside "${SERVICE}"
  !insertmacro MoveAside "${GUI}"

  File "${SRC}\${GUI}"
  File "${SRC}\${SERVICE}"
  File "${SRC}\README.md"
  File "${SRC}\LICENSE"
  WriteUninstaller "$INSTDIR\${UNINSTALLER}"

  CreateShortcut "$SMPROGRAMS\${APP}.lnk" "$INSTDIR\${GUI}"

  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${APP}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "PoliNetwork APS"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "URLInfoAbout" "https://github.com/PoliNetworkOrg/esign"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" '"$INSTDIR\${GUI}",0'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\${UNINSTALLER}"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\${UNINSTALLER}" /S'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "EstimatedSize" "$0"

  ; Registers the link and the start at login, and starts the service.
  nsExec::Exec '"$INSTDIR\${SERVICE}" setup'
  Pop $0
  ${If} $0 != "0"
  ${AndIf} $Update == "0"
    MessageBox MB_ICONEXCLAMATION "${APP} was installed but could not start. Open it from the Start menu to see why."
  ${EndIf}
SectionEnd

Section "Uninstall"
  ; Removes the start at login and the link handler.
  nsExec::Exec '"$INSTDIR\${SERVICE}" uninstall'
  Pop $0
  !insertmacro StopFromHere "${GUI}"
  !insertmacro StopFromHere "${SERVICE}"
  Sleep 500
  Delete "$INSTDIR\${GUI}"
  Delete "$INSTDIR\${GUI}.old"
  Delete "$INSTDIR\${SERVICE}"
  Delete "$INSTDIR\${SERVICE}.old"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\${UNINSTALLER}"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\${APP}.lnk"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
SectionEnd
