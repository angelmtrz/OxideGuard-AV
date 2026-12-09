; HU-25: what the installer adds to the one Tauri generates.
;
; Install: the service (og-service install), the notifier started at every
; sign-in (HU-24) and the oxideguard: links notifications open.
; Uninstall: all of that again, and the data folder, so nothing is left
; behind (RNF-07). An update keeps the data.

!define OG_RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define OG_PROTOCOL_KEY "Software\Classes\oxideguard"
!define OG_WINDOW "$INSTDIR\${MAINBINARYNAME}.exe"

!macro NSIS_HOOK_PREINSTALL
  ; An earlier version: stop and remove its service so its files can be
  ; replaced. POSTINSTALL registers it again.
  ${If} ${FileExists} "$INSTDIR\og-service.exe"
    ExecWait '"$INSTDIR\og-service.exe" uninstall'
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ExecWait '"$INSTDIR\og-service.exe" install' $0
  ${If} $0 <> 0
    MessageBox MB_ICONEXCLAMATION|MB_OK "No se pudo instalar el servicio de OxideGuard (código $0)." /SD IDOK
  ${EndIf}

  WriteRegStr HKLM "${OG_RUN_KEY}" "OxideGuard" '"${OG_WINDOW}" --notifier'

  WriteRegStr HKLM "${OG_PROTOCOL_KEY}" "" "URL:OxideGuard"
  WriteRegStr HKLM "${OG_PROTOCOL_KEY}" "URL Protocol" ""
  WriteRegStr HKLM "${OG_PROTOCOL_KEY}\shell\open\command" "" '"${OG_WINDOW}" "%1"'

  ; Notifications for this session start now, as the user and not elevated.
  nsis_tauri_utils::RunAsUser "${OG_WINDOW}" "--notifier"
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ${If} ${FileExists} "$INSTDIR\og-service.exe"
    ExecWait '"$INSTDIR\og-service.exe" uninstall'
  ${EndIf}
  DeleteRegValue HKLM "${OG_RUN_KEY}" "OxideGuard"
  DeleteRegKey HKLM "${OG_PROTOCOL_KEY}"
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode <> 1
    ; State, quarantine, signatures and logs of the service.
    SetShellVarContext all
    RMDir /r "$APPDATA\OxideGuard"
    SetShellVarContext current
  ${EndIf}
!macroend
