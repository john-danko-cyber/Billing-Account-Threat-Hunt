# Billing Account Threat Hunt

A threat hunt in Microsoft Defender Advanced Hunting (Log Analytics workspace `LAW-HuntPractice`) for the fictional company Nimbus Health. I used KQL on custom logon, process, and file tables to find out who was behind suspicious activity on the billing analyst account `j.morris`, what they did, and how far they got.

## Summary

Between March 10 and March 11, 2026, the billing analyst account `j.morris` was used by an external, hands-on-keyboard intruder over RDP from two public IP addresses, `136.144.33.18` and `193.36.225.245`. They logged on to the billing workstation `nh-wks-bill-01` and used only valid credentials and built-in Windows tools.

From there the account went well outside a billing submitter's role. It modified an approved invoice, created a new approved invoice that had no matching submission in `Pending`, and edited the reconciliation file and the billing audit trail. It then browsed HR shares, copied a payroll file into the Billing `Exceptions` folder, and renamed it to look like a routine billing exception. After running discovery commands, it used RDP to move to an IT workstation (`nh-wks-it-01`) and the file server (`nh-fs-01`), where it copied and opened another employee's payroll review, `payroll_review_dpatel_20260311.txt`.

I found no malware, dropped files, persistence, or command and control traffic, so this was not an automated malware infection. The external RDP logons, the deliberate audit trail edits, the disguised payroll file, and the recon and lateral movement also rule out an accidental insider mistake. The root cause is a lack of least privilege, combined with RDP that was reachable from the internet.

## My Role

I worked the hunt myself in Defender Advanced Hunting. I started by scoping the account, then separated normal activity from the attacker activity. The normal activity was repeated OneDrive update cleanup on `nh-wks-bill-01` and the scheduled `cscript.exe` baseline script (`C:\scripts\billing-baseline.vbs`) that writes `pending_claim_CLM-*.csv` files to `Pending`. From there I followed the file activity into the Billing share, the discovery commands, and the RDP sessions to the other hosts, and built the timeline below. I also wrote the investigation report linked under Evidence.

The scenario, the workspace, and the log tables were provided by The Cyber Range. Nimbus Health, its hosts, accounts, and the IP addresses are part of that training scenario.

## Evidence

### Full report

- [Investigation Report (PDF)](report/The_Billing_Account_Investigation_Report.pdf)
- [Investigation Report (Markdown)](report/The_Billing_Account_Investigation_Report.md)

### KQL queries

All queries are also saved in [queries/hunt-queries.kql](queries/hunt-queries.kql).

External RDP logons for `j.morris`:

```kql
BillingAcctPracticeLogon_CL
| where AccountName == "j.morris" and LogonType == "RemoteInteractive"
| project Timestamp, DeviceName, ActionType, LogonType, RemoteIP
| order by Timestamp asc
```

Discovery and lateral movement commands, with OneDrive cleanup noise filtered out:

```kql
BillingAcctPracticeProcess_CL
| where AccountName == "j.morris"
| where ProcessCommandLine !contains "OneDrive"
| where InitiatingProcessFileName in~ ("cmd.exe", "powershell.exe")
| project Timestamp, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp asc
```

Key tampered and staged files:

```kql
BillingAcctPracticeFile_CL
| where FileName has_any ("INV-664215", "INV-773221", "review_audit_20260311", "payroll_exception_reference", "payroll_review_dpatel")
| project Timestamp, DeviceName, ActionType, FolderPath, FileName
| order by Timestamp asc
```

### External RDP logons

`j.morris` had successful `RemoteInteractive` logons on `nh-wks-bill-01` from the public addresses `193.36.225.245` (March 8) and `136.144.33.18` (March 9 and March 10). Other rows show internal addresses such as `10.0.8.8` or no remote IP.

![External RDP logons for j.morris](screenshots/01-external-rdp-logons.png)

### Discovery commands

On March 11, `j.morris` ran `hostname`, `net use`, `net view`, and `net view \NH-FS-01` from `cmd.exe` on `nh-wks-bill-01` between 8:42 AM and 8:44 AM. From 9:16 AM to 9:20 AM, PowerShell ran `"net.exe" view`, `"net.exe" view /domain:nimbus`, `ARP.EXE -a`, and `nslookup.exe` lookups for internal addresses.

![Discovery commands run by j.morris](screenshots/02-discovery-commands.png)

### RDP lateral movement

Between 9:25 AM and 9:36 AM, `cmd.exe` on `nh-wks-bill-01` launched `mstsc` toward `10.1.0.235`, `10.1.0.233`, and `10.1.0.234`. Sessions opened on `nh-wks-it-01` at 9:27 AM and on `nh-fs-01` at 9:36 AM. At 9:37 AM on `nh-fs-01`, PowerShell ran `"whoami.exe" /groups` and `"net.exe" share`.

![mstsc lateral movement and checks on nh-fs-01](screenshots/03-rdp-lateral-movement.png)

### Billing tampering and payroll staging

This query pulls the invoice, audit trail, and payroll files together. It shows the approved invoice activity on March 11 around 8:10 AM to 8:12 AM, the edit to `review_audit_20260311.txt` at 8:13 AM, the rename to `payroll_exception_reference_20260311.txt.txt` in Billing `Exceptions` at 9:02 AM, and `payroll_review_dpatel_20260311.txt` being copied into `C:\Users\j.morris\Documents` on `nh-fs-01` at 9:40 AM.

![Billing tampering and payroll staging](screenshots/04-billing-tampering-and-payroll-staging.png)

### Timeline (March 11, 2026)

| Time | Host | What happened |
|---|---|---|
| 8:10:57 AM - 8:11:10 AM | nh-fs-01 | Opened and modified `C:\Shares\Billing\2026-03\Approved\approved_pending_invoice_INV-664215_20260310.txt` |
| 8:11:34 AM - 8:12:16 AM | nh-fs-01 | Created `New Text Document.txt` in `Approved`, renamed it to `approved_pending_invoice_INV-773221_20260311.txt` (no matching file in `Pending`), and modified it |
| 8:12:29 AM - 8:12:59 AM | nh-fs-01 | Opened and modified `Reconciliation\billing_reconciliation_20260311.txt` |
| 8:13:12 AM - 8:13:59 AM | nh-fs-01 | Opened and modified the audit log `AuditTrail\review_audit_20260311.txt` |
| 8:42 AM - 8:44 AM | nh-wks-bill-01 | `whoami`, `hostname`, `net use`, `net view`, `net view \NH-FS-01` |
| 8:49:56 AM - 9:00:06 AM | File shares | Browsed HR shares: Compensation, Payroll, and Awards files |
| 9:01:47 AM | nh-fs-01 | Copied `temp_payroll_review_jmorris_20260311.txt.txt` into `Billing\2026-03\Exceptions\` |
| 9:02:01 AM | nh-fs-01 | Renamed it to `payroll_exception_reference_20260311.txt.txt` |
| 9:16 AM - 9:20 AM | nh-wks-bill-01 | `net view`, `net view /domain:nimbus`, `arp -a`, `nslookup` for internal addresses |
| 9:25 AM - 9:36 AM | nh-wks-bill-01 | `mstsc` toward `10.1.0.235`, `10.1.0.233`, and `10.1.0.234` |
| 9:27:11 AM | nh-wks-it-01 | RDP session opened |
| 9:36:56 AM | nh-fs-01 | RDP session opened |
| 9:37 AM | nh-fs-01 | `whoami /groups` and `net share` |
| 9:40:08 AM - 9:40:13 AM | nh-fs-01 | Copied and opened `payroll_review_dpatel_20260311.txt` in `C:\Users\j.morris\Documents` |

### Indicators

| Type | Indicator | Notes |
|---|---|---|
| Account | `j.morris` | Compromised billing analyst (submissions) account |
| Source IP | `136.144.33.18` | External RDP logons to nh-wks-bill-01 |
| Source IP | `193.36.225.245` | External RDP logon to nh-wks-bill-01 |
| Host | `nh-wks-bill-01` | Billing workstation where the external RDP sessions landed |
| Host | `nh-wks-it-01` | Lateral movement target |
| Host | `nh-fs-01` | File server, lateral movement target and payroll collection |
| Internal IPs | `10.1.0.233`, `10.1.0.234`, `10.1.0.235` | Looked up with nslookup and targeted with mstsc |
| File | `approved_pending_invoice_INV-664215_20260310.txt` | Approved invoice modified |
| File | `approved_pending_invoice_INV-773221_20260311.txt` | New approved invoice created with no Pending submission |
| File | `review_audit_20260311.txt` | Audit trail modified |
| File | `payroll_exception_reference_20260311.txt.txt` | Payroll file disguised in Billing Exceptions |
| File | `payroll_review_dpatel_20260311.txt` | Another employee's payroll review copied and opened |
| Tools | `cmd.exe`, `powershell.exe`, `net.exe`, `arp.exe`, `nslookup.exe`, `mstsc.exe`, `whoami.exe` | Built-in Windows tools (living off the land) |

### Root cause: least privilege

The main control failure was least privilege. A billing submissions account could write to the `Approved` sign-off folder, `Reconciliation`, and `AuditTrail`, could read HR and Payroll shares, and could log on over RDP to an IT workstation and the file server. With RDP exposed to the internet, valid credentials were enough to change invoices, edit audit records, and collect payroll data. No malware or software exploit was needed.

### Recommended remediation

1. Reset the password for `j.morris`, revoke its active sessions, and find out how the credentials were exposed.
2. Turn off direct external RDP to internal workstations and servers, and require VPN with MFA for remote access.
3. Limit billing submitters to `Pending`, and make `Approved` and `AuditTrail` read-only or limited to reviewers and admins.
4. Remove billing accounts from the HR, Compensation, Awards, and Payroll shares.
5. Limit RDP logon rights on `nh-fs-01` and `nh-wks-it-01` to IT administrators.
6. Review the two approved invoices, the reconciliation file, and the audit trail for unauthorized changes, and remove the staged payroll copies after preserving evidence.

## Skills Demonstrated

- Threat hunting with KQL in Microsoft Defender Advanced Hunting
- Filtering baseline noise (OneDrive update cleanup, scheduled scripts) from attacker activity
- Correlating logon, process, and file events into a timeline
- Identifying living off the land discovery and RDP lateral movement
- Root cause analysis and least privilege recommendations
- Incident documentation

## Disclaimer

This is a training scenario from The Cyber Range. Nimbus Health, its hosts, accounts, files, and IP addresses are part of the scenario and are not a real production environment. The hunting, analysis, and write-up are my own.
