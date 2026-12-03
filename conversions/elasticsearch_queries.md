# Sigma Rules Converted to Elasticsearch Lucene

Generated with sigma-cli v3.1.0 (online pypi.org: 4.1.0)

## Suspicious Outbound Connection Indicators (C2 Beaconing)
```lucene
EventID:3 AND ((((Image:(*\\rundll32.exe OR *\\regsvr32.exe OR *\\mshta.exe OR *\\certutil.exe OR *\\msbuild.exe OR *\\installutil.exe OR *\\regasm.exe OR *\\regsvcs.exe)) AND Initiated:true) AND (NOT (DestinationIp:(10.* OR 172.16.* OR 172.17.* OR 172.18.* OR 172.19.* OR 172.20.* OR 172.21.* OR 172.22.* OR 172.23.* OR 172.24.* OR 172.25.* OR 172.26.* OR 172.27.* OR 172.28.* OR 172.29.* OR 172.30.* OR 172.31.* OR 192.168.* OR 127.*)))) OR (((DestinationPort:(4444 OR 5555 OR 8443 OR 8080 OR 1337 OR 6666 OR 9090 OR 3389)) AND Initiated:true) AND (NOT (DestinationIp:(10.* OR 172.16.* OR 172.17.* OR 172.18.* OR 172.19.* OR 172.20.* OR 172.21.* OR 172.22.* OR 172.23.* OR 172.24.* OR 172.25.* OR 172.26.* OR 172.27.* OR 172.28.* OR 172.29.* OR 172.30.* OR 172.31.* OR 192.168.* OR 127.*)))) OR (((Image:(*\\powershell.exe OR *\\pwsh.exe)) AND Initiated:true AND DestinationIsIpv6:false) AND (NOT (DestinationIp:(10.* OR 172.16.* OR 172.17.* OR 172.18.* OR 172.19.* OR 172.20.* OR 172.21.* OR 172.22.* OR 172.23.* OR 172.24.* OR 172.25.* OR 172.26.* OR 172.27.* OR 172.28.* OR 172.29.* OR 172.30.* OR 172.31.* OR 192.168.* OR 127.*))) AND (NOT ((DestinationPort:(80 OR 443)) AND (DestinationHostname:(*.microsoft.com OR *.windowsupdate.com OR *.office.com OR *.live.com))))))
```

## Suspicious LSASS Memory Access
```lucene
EventID:10 AND ((TargetImage:*\\lsass.exe AND (GrantedAccess:(*0x1010* OR *0x1410* OR *0x1F0FFF* OR *0x1FFFFF*))) AND (NOT (SourceImage:(*\\wmiprvse.exe OR *\\taskmgr.exe OR *\\procexp64.exe OR *\\procexp.exe OR *\\MsMpEng.exe OR *\\csrss.exe OR *\\lsm.exe OR *\\svchost.exe))))
```

## Registry SAM/SECURITY/SYSTEM Hive Export
```lucene
EventID:1 AND ((Image:*\\reg.exe AND (CommandLine:(*save* OR *export*))) AND (CommandLine:(*hklm\\sam* OR *hklm\\security* OR *hklm\\system*)))
```

## Windows Defender Tampering via Command Line
```lucene
EventID:1 AND ((((Image:(*\\powershell.exe OR *\\pwsh.exe)) AND (CommandLine:(*Set\-MpPreference* OR *Add\-MpPreference*))) AND (CommandLine:(*DisableRealtimeMonitoring\ $true* OR *DisableRealtimeMonitoring\ 1* OR *DisableBehaviorMonitoring\ $true* OR *DisableBlockAtFirstSeen\ $true* OR *DisableIOAVProtection\ $true* OR *DisableScriptScanning\ $true* OR *DisableIntrusionPreventionSystem\ $true*))) OR (CommandLine:*Set\-MpPreference* AND CommandLine:*\-ExclusionPath*) OR ((Image:(*\\sc.exe OR *\\net.exe OR *\\net1.exe)) AND (CommandLine:(*WinDefend* OR *WdNisSvc* OR *SecurityHealthService*)) AND (CommandLine:(*stop* OR *delete* OR *disabled*))) OR (Image:*\\reg.exe AND (CommandLine:*Windows\ Defender* AND CommandLine:*DisableAntiSpyware*)))
```

## Windows Security Event Log Clearing
```lucene
EventID:1 AND (((Image:*\\wevtutil.exe AND (CommandLine:(*cl\ * OR *clear\-log*))) AND (CommandLine:(*Security* OR *System* OR *Application* OR *Microsoft\-Windows\-Sysmon* OR *Windows\ PowerShell*))) OR ((Image:(*\\powershell.exe OR *\\pwsh.exe)) AND (CommandLine:(*Clear\-EventLog* OR *Remove\-EventLog* OR *Limit\-EventLog* OR *\[System.Diagnostics.Eventing.Reader.EventLogSession\]\:\:GlobalSession.ClearLog*))) OR (Image:*\\fsutil.exe AND (CommandLine:*usn* AND CommandLine:*deletejournal*)))
```

## Potential DLL Side-Loading from Unusual Directory
```lucene
EventID:1 AND ((Image:(*\\rundll32.exe OR *\\msdeploy.exe OR *\\consent.exe OR *\\winword.exe OR *\\excel.exe OR *\\msdt.exe OR *\\presentationhost.exe OR *\\control.exe OR *\\explorer.exe)) AND (Image:(*\\Users\\Public* OR *\\Temp\\* OR *\\AppData\\Local\\Temp* OR *\\Downloads\\* OR *\\Desktop\\* OR *\\ProgramData\\* OR *\\Recycle*)) AND (NOT (Image:(C\:\\Windows\\* OR C\:\\Program\ Files\\* OR C\:\\Program\ Files\ \(x86\)\\*))))
```

## Suspicious PowerShell Execution Patterns
```lucene
EventID:1 AND ((Image:(*\\powershell.exe OR *\\pwsh.exe)) AND ((CommandLine:(*\-enc* OR *\-EncodedCommand* OR *\-ec\ *)) OR (CommandLine:*\-ExecutionPolicy* AND CommandLine:*Bypass*) OR (CommandLine:*\-NoProfile* AND CommandLine:*\-NonInteractive* AND CommandLine:*\-WindowStyle* AND CommandLine:*Hidden*) OR (CommandLine:(*Net.WebClient* OR *DownloadString* OR *DownloadFile* OR *Invoke\-WebRequest* OR *iwr\ * OR *wget\ * OR *curl\ * OR *Start\-BitsTransfer*)) OR (CommandLine:(*Invoke\-Expression* OR *IEX\(* OR *IEX\ \(* OR *iex\ '* OR *iex\ \"*))))
```

## PsExec Lateral Movement via Named Pipes
```lucene
(EventID:(17 OR 18)) AND ((PipeName:(\\PSEXESVC OR \\PSEXESVC\-*)) OR (PipeName:(\\RemCom_communicaton OR \\RemCom_stdin* OR \\RemCom_stdout* OR \\RemCom_stderr*)) OR PipeName:\\csexecsvc*)
```

## Registry Run Key Persistence Modification
```lucene
EventID:13 AND ((TargetObject:(*\\CurrentVersion\\Run\\* OR *\\CurrentVersion\\RunOnce\\* OR *\\CurrentVersion\\RunServices\\* OR *\\CurrentVersion\\RunServicesOnce\\* OR *\\CurrentVersion\\Explorer\\User\ Shell\ Folders* OR *\\CurrentVersion\\Explorer\\Shell\ Folders*)) AND (Details:(*\\Users\\Public* OR *\\Temp\\* OR *\\AppData\\Local\\Temp* OR *\\Downloads\\* OR *%APPDATA%* OR *%TEMP%* OR *%PUBLIC%* OR *powershell* OR *cmd.exe\ \/c* OR *mshta* OR *wscript* OR *cscript* OR *rundll32* OR *regsvr32*)) AND (NOT (Image:(*\\msiexec.exe OR *\\MsMpEng.exe OR *\\TiWorker.exe OR *\\OneDriveSetup.exe OR *\\GoogleUpdate.exe))))
```

## Suspicious Scheduled Task Creation
```lucene
EventID:1 AND ((Image:*\\schtasks.exe AND CommandLine:*\/create*) AND ((CommandLine:(*\\Users\\Public* OR *\\Temp\\* OR *\\AppData\\Local\\Temp* OR *\\Downloads\\* OR *\\ProgramData\\* OR *%APPDATA%* OR *%TEMP%* OR *%PUBLIC%*)) OR (CommandLine:(*\/ru\ SYSTEM* OR *\/ru\ \"SYSTEM\"* OR *\/ru\ NT\ AUTHORITY\\SYSTEM*)) OR (CommandLine:(*\/sc\ onlogon* OR *\/sc\ onstart* OR *\/sc\ onidle*))) AND (NOT (ParentImage:(*\\msiexec.exe OR *\\setup.exe OR *\\MsMpEng.exe OR *\\TiWorker.exe))))
```

