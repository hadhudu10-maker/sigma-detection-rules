# Sigma Rules Converted to Splunk SPL

Generated with sigma-cli v3.1.0 (online pypi.org: 4.1.0)

## Suspicious Outbound Connection Indicators (C2 Beaconing)
```spl
EventID=3 (Image IN ("*\\rundll32.exe", "*\\regsvr32.exe", "*\\mshta.exe", "*\\certutil.exe", "*\\msbuild.exe", "*\\installutil.exe", "*\\regasm.exe", "*\\regsvcs.exe") Initiated="true" NOT (DestinationIp IN ("10.*", "172.16.*", "172.17.*", "172.18.*", "172.19.*", "172.20.*", "172.21.*", "172.22.*", "172.23.*", "172.24.*", "172.25.*", "172.26.*", "172.27.*", "172.28.*", "172.29.*", "172.30.*", "172.31.*", "192.168.*", "127.*"))) OR (DestinationPort IN (4444, 5555, 8443, 8080, 1337, 6666, 9090, 3389) Initiated="true" NOT (DestinationIp IN ("10.*", "172.16.*", "172.17.*", "172.18.*", "172.19.*", "172.20.*", "172.21.*", "172.22.*", "172.23.*", "172.24.*", "172.25.*", "172.26.*", "172.27.*", "172.28.*", "172.29.*", "172.30.*", "172.31.*", "192.168.*", "127.*"))) OR (Image IN ("*\\powershell.exe", "*\\pwsh.exe") Initiated="true" DestinationIsIpv6="false" NOT (DestinationIp IN ("10.*", "172.16.*", "172.17.*", "172.18.*", "172.19.*", "172.20.*", "172.21.*", "172.22.*", "172.23.*", "172.24.*", "172.25.*", "172.26.*", "172.27.*", "172.28.*", "172.29.*", "172.30.*", "172.31.*", "192.168.*", "127.*")) NOT (DestinationPort IN (80, 443) DestinationHostname IN ("*.microsoft.com", "*.windowsupdate.com", "*.office.com", "*.live.com")))
```

## Suspicious LSASS Memory Access
```spl
EventID=10 TargetImage="*\\lsass.exe" GrantedAccess IN ("*0x1010*", "*0x1410*", "*0x1F0FFF*", "*0x1FFFFF*") NOT (SourceImage IN ("*\\wmiprvse.exe", "*\\taskmgr.exe", "*\\procexp64.exe", "*\\procexp.exe", "*\\MsMpEng.exe", "*\\csrss.exe", "*\\lsm.exe", "*\\svchost.exe"))
```

## Registry SAM/SECURITY/SYSTEM Hive Export
```spl
EventID=1 Image="*\\reg.exe" CommandLine IN ("*save*", "*export*") CommandLine IN ("*hklm\\sam*", "*hklm\\security*", "*hklm\\system*")
```

## Windows Defender Tampering via Command Line
```spl
EventID=1 (Image IN ("*\\powershell.exe", "*\\pwsh.exe") CommandLine IN ("*Set-MpPreference*", "*Add-MpPreference*") CommandLine IN ("*DisableRealtimeMonitoring $true*", "*DisableRealtimeMonitoring 1*", "*DisableBehaviorMonitoring $true*", "*DisableBlockAtFirstSeen $true*", "*DisableIOAVProtection $true*", "*DisableScriptScanning $true*", "*DisableIntrusionPreventionSystem $true*")) OR (CommandLine="*Set-MpPreference*" CommandLine="*-ExclusionPath*") OR (Image IN ("*\\sc.exe", "*\\net.exe", "*\\net1.exe") CommandLine IN ("*WinDefend*", "*WdNisSvc*", "*SecurityHealthService*") CommandLine IN ("*stop*", "*delete*", "*disabled*")) OR (Image="*\\reg.exe" CommandLine="*Windows Defender*" CommandLine="*DisableAntiSpyware*")
```

## Windows Security Event Log Clearing
```spl
EventID=1 (Image="*\\wevtutil.exe" CommandLine IN ("*cl *", "*clear-log*") CommandLine IN ("*Security*", "*System*", "*Application*", "*Microsoft-Windows-Sysmon*", "*Windows PowerShell*")) OR (Image IN ("*\\powershell.exe", "*\\pwsh.exe") CommandLine IN ("*Clear-EventLog*", "*Remove-EventLog*", "*Limit-EventLog*", "*[System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.ClearLog*")) OR (Image="*\\fsutil.exe" CommandLine="*usn*" CommandLine="*deletejournal*")
```

## Potential DLL Side-Loading from Unusual Directory
```spl
EventID=1 Image IN ("*\\rundll32.exe", "*\\msdeploy.exe", "*\\consent.exe", "*\\winword.exe", "*\\excel.exe", "*\\msdt.exe", "*\\presentationhost.exe", "*\\control.exe", "*\\explorer.exe") Image IN ("*\\Users\\Public*", "*\\Temp\\*", "*\\AppData\\Local\\Temp*", "*\\Downloads\\*", "*\\Desktop\\*", "*\\ProgramData\\*", "*\\Recycle*") NOT (Image IN ("C:\\Windows\\*", "C:\\Program Files\\*", "C:\\Program Files (x86)\\*"))
```

## Suspicious PowerShell Execution Patterns
```spl
EventID=1 Image IN ("*\\powershell.exe", "*\\pwsh.exe") CommandLine IN ("*-enc*", "*-EncodedCommand*", "*-ec *") OR (CommandLine="*-ExecutionPolicy*" CommandLine="*Bypass*") OR (CommandLine="*-NoProfile*" CommandLine="*-NonInteractive*" CommandLine="*-WindowStyle*" CommandLine="*Hidden*") OR CommandLine IN ("*Net.WebClient*", "*DownloadString*", "*DownloadFile*", "*Invoke-WebRequest*", "*iwr *", "*wget *", "*curl *", "*Start-BitsTransfer*") OR CommandLine IN ("*Invoke-Expression*", "*IEX(*", "*IEX (*", "*iex '*", "*iex \"*")
```

## PsExec Lateral Movement via Named Pipes
```spl
EventID IN (17, 18) PipeName IN ("\\PSEXESVC", "\\PSEXESVC-*") OR PipeName IN ("\\RemCom_communicaton", "\\RemCom_stdin*", "\\RemCom_stdout*", "\\RemCom_stderr*") OR PipeName="\\csexecsvc*"
```

## Registry Run Key Persistence Modification
```spl
EventID=13 TargetObject IN ("*\\CurrentVersion\\Run\\*", "*\\CurrentVersion\\RunOnce\\*", "*\\CurrentVersion\\RunServices\\*", "*\\CurrentVersion\\RunServicesOnce\\*", "*\\CurrentVersion\\Explorer\\User Shell Folders*", "*\\CurrentVersion\\Explorer\\Shell Folders*") Details IN ("*\\Users\\Public*", "*\\Temp\\*", "*\\AppData\\Local\\Temp*", "*\\Downloads\\*", "*%APPDATA%*", "*%TEMP%*", "*%PUBLIC%*", "*powershell*", "*cmd.exe /c*", "*mshta*", "*wscript*", "*cscript*", "*rundll32*", "*regsvr32*") NOT (Image IN ("*\\msiexec.exe", "*\\MsMpEng.exe", "*\\TiWorker.exe", "*\\OneDriveSetup.exe", "*\\GoogleUpdate.exe"))
```

## Suspicious Scheduled Task Creation
```spl
EventID=1 Image="*\\schtasks.exe" CommandLine="*/create*" CommandLine IN ("*\\Users\\Public*", "*\\Temp\\*", "*\\AppData\\Local\\Temp*", "*\\Downloads\\*", "*\\ProgramData\\*", "*%APPDATA%*", "*%TEMP%*", "*%PUBLIC%*") OR CommandLine IN ("*/ru SYSTEM*", "*/ru \"SYSTEM\"*", "*/ru NT AUTHORITY\\SYSTEM*") OR CommandLine IN ("*/sc onlogon*", "*/sc onstart*", "*/sc onidle*") NOT (ParentImage IN ("*\\msiexec.exe", "*\\setup.exe", "*\\MsMpEng.exe", "*\\TiWorker.exe"))
```

