
#  Active Directory Enumeration Detections

This README collects Microsoft Defender Advanced Hunting (AQL/Kusto) detection queries focused on Active Directory enumeration techniques.

## How to use
- Paste the KQL query into Microsoft Defender Advanced Hunting (Advanced Hunting > New query) or adapt it for your SIEM.
- Replace the `timeframe` value to the desired lookback (e.g., `7d`, `30d`).
- Add exclusions for known management hosts and service accounts to reduce false positives.
- Consider enrichment (user, device, process tree) and correlation with other detections before escalating.

---


1) AD User Enumeration — net user /domain  
Description: Detects net.exe usage enumerating domain users.  
MITRE: T1087.002 (Account Discovery) — Severity: Medium  
KQL:
```kusto
let timeframe = 7d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where FileName =~ "net.exe"
| where ProcessCommandLine has "user" and ProcessCommandLine has "/domain"
| project Timestamp, DeviceName, FileName, InitiatingProcessFileName, AccountName, ProcessCommandLine, ReportId
| sort by Timestamp desc
```

2) AD Group Enumeration — net group /domain  
Description: Detects net.exe enumerating domain groups.  
MITRE: T1069.002 (Group Discovery) — Severity: Medium  
KQL:
```kusto
let timeframe = 7d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where FileName =~ "net.exe"
| where ProcessCommandLine has "group" and ProcessCommandLine has "/domain"
| project Timestamp, DeviceName, FileName, InitiatingProcessFileName, AccountName, ProcessCommandLine, ReportId
| sort by Timestamp desc
```

3) AD Domain Enumeration via .NET  
Description: Detects PowerShell calls to the .NET API to retrieve the current domain.  
MITRE: T1087 (Account Discovery) — Severity: Medium  
KQL:
```kusto
let timeframe = 7d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where tolower(FileName) in ("powershell.exe","pwsh.exe")
| where ProcessCommandLine contains "[System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain"
| project Timestamp, DeviceName, FileName, AccountName, ProcessCommandLine, InitiatingProcessFileName, ReportId
| sort by Timestamp desc
```

4) LDAP Enumeration with DirectorySearcher  
Description: Detects instantiation of System.DirectoryServices.DirectorySearcher from PowerShell (LDAP enumeration).  
MITRE: T1257 (Query LDAP) / T1087 — Severity: Medium  
KQL:
```kusto
let timeframe = 7d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where tolower(FileName) in ("powershell.exe","pwsh.exe")
| where ProcessCommandLine contains "System.DirectoryServices.DirectorySearcher"
| project Timestamp, DeviceName, FileName, AccountName, ProcessCommandLine, InitiatingProcessFileName, ReportId
| sort by Timestamp desc
```

5) PowerView — Get-NetDomain  
Description: Detects PowerView Get-NetDomain usage.  
MITRE: T1087 (Account Discovery) — Severity: Medium  
KQL:
```kusto
let timeframe = 7d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where tolower(FileName) in ("powershell.exe","pwsh.exe")
| where ProcessCommandLine has "Get-NetDomain"
| project Timestamp, DeviceName, FileName, AccountName, ProcessCommandLine, InitiatingProcessFileName, ReportId
| sort by Timestamp desc
```

6) PowerView — Get-NetUser  
Description: Detects Get-NetUser usage for user enumeration.  
MITRE: T1087.002 — Severity: Medium  
KQL:
```kusto
let timeframe = 7d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where tolower(FileName) in ("powershell.exe","pwsh.exe")
| where ProcessCommandLine has "Get-NetUser"
| project Timestamp, DeviceName, FileName, AccountName, ProcessCommandLine, InitiatingProcessFileName, ReportId
| sort by Timestamp desc
```

7) PowerView — Get-NetGroup  
Description: Detects Get-NetGroup usage for group enumeration.  
MITRE: T1069.002 — Severity: Medium  
KQL:
```kusto
let timeframe = 7d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where tolower(FileName) in ("powershell.exe","pwsh.exe")
| where ProcessCommandLine has "Get-NetGroup"
| project Timestamp, DeviceName, FileName, AccountName, ProcessCommandLine, InitiatingProcessFileName, ReportId
| sort by Timestamp desc
```

8) AD Computer Enumeration — Get-NetComputer  
Description: Detects Get-NetComputer usage to enumerate domain computers.  
MITRE: T1087.003 (Computer Account Discovery) — Severity: Medium  
KQL:
```kusto
let timeframe = 7d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where tolower(FileName) in ("powershell.exe","pwsh.exe")
| where ProcessCommandLine has "Get-NetComputer"
| project Timestamp, DeviceName, FileName, AccountName, ProcessCommandLine, InitiatingProcessFileName, ReportId
| sort by Timestamp desc
```

9) Service Principal Name Enumeration — setspn -L / Get-NetUser -SPN  
Description: Detects use of setspn to enumerate SPNs and PowerView SPN lookups. Useful to find Kerberoast targets.  
MITRE: T1087 / T1558.003 — Severity: High (if unusual)  
KQL (setspn):
```kusto
let timeframe = 7d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where tolower(FileName) =~ "setspn.exe"
| where ProcessCommandLine has "-l" or ProcessCommandLine has "-L"
| project Timestamp, DeviceName, FileName, AccountName, ProcessCommandLine, InitiatingProcessFileName, ReportId
| sort by Timestamp desc
```
KQL (Get-NetUser -SPN):
```kusto
let timeframe = 7d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where tolower(FileName) in ("powershell.exe","pwsh.exe")
| where ProcessCommandLine has "Get-NetUser" and ProcessCommandLine has "SPN"
| project Timestamp, DeviceName, FileName, AccountName, ProcessCommandLine, InitiatingProcessFileName, ReportId
| sort by Timestamp desc
```

10) Object Permission Enumeration — Get-ObjectAcl  
Description: Detects collection of ACLs/permissions (possible reconnaissance for escalation).  
MITRE: T1069 / Permission Discovery — Severity: Medium/High  
KQL:
```kusto
let timeframe = 7d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where tolower(FileName) in ("powershell.exe","pwsh.exe")
| where ProcessCommandLine has "Get-ObjectAcl"
| project Timestamp, DeviceName, FileName, AccountName, ProcessCommandLine, InitiatingProcessFileName, ReportId
| sort by Timestamp desc
```

11) Domain Share Enumeration — Find-DomainShare  
Description: Detects Find-DomainShare usage for discovering domain shares.  
MITRE: T1135 (Network Share Discovery) — Severity: Medium  
KQL:
```kusto
let timeframe = 7d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where tolower(FileName) in ("powershell.exe","pwsh.exe")
| where ProcessCommandLine has "Find-DomainShare"
| project Timestamp, DeviceName, FileName, AccountName, ProcessCommandLine, InitiatingProcessFileName, ReportId
| sort by Timestamp desc
```

12) BloodHound / SharpHound Data Collection  
Description: Detects BloodHound/SharpHound collection via PowerShell or binaries. Uses case‑insensitive regex.  
MITRE: T1018 / T1087 / T1033 — Severity: High  
KQL:
```kusto
let timeframe = 14d;
DeviceProcessEvents
| where Timestamp > ago(timeframe)
| where ProcessCommandLine matches regex @"(?i)(invoke-bloodhound|bloodhound|sharphound|sharp[hH]ound)"
| project Timestamp, DeviceName, FileName, AccountName, ProcessCommandLine, InitiatingProcessFileName, ReportId
| sort by Timestamp desc
```
