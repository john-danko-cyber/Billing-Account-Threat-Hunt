# Threat Hunt Investigation Report: The Billing Account (Nimbus Health)

**Analyst:** John Danko  
**Workspace:** `LAW-HuntPractice`  
**Scope:** `nh-*` hosts, March 9 to March 18, 2026  
**Compromised Account:** `j.morris` (Billing Analyst, Submissions)

---

## Executive Summary

Between March 10 and March 11, 2026, the billing analyst account `j.morris` was used by an external, hands-on-keyboard intruder over Remote Desktop (RDP) from two external public IP addresses (`136.144.33.18` and `193.36.225.245`). Using only valid credentials and native Windows tools (living off the land), the operator stepped outside the account's submissions role to modify and fabricate approved invoices, alter the billing audit trail, access HR and payroll shares, disguise a stolen payroll file inside the billing Exceptions folder, perform internal network discovery, and move laterally via RDP to an IT workstation (`nh-wks-it-01`) and the file server (`nh-fs-01`), where they opened another employee's payroll review (`payroll_review_dpatel_20260311.txt`).

No malware, dropped binaries, persistence mechanisms, or external C2 beacons were observed, ruling out an automated malware infection. At the same time, the external public-IP RDP sessions, deliberate audit-trail tampering, disguised payroll staging, and active internal reconnaissance and lateral movement rule out an accidental insider mistake.

---

## Investigation Findings & Timeline

### 1. Account & Initial Access
- **Target Account:** `j.morris` (766 process events in `BillingAcctPracticeProcess_CL`).
- **Session Type & Sources:** `RemoteInteractive` (RDP) logons to `nh-wks-bill-01.corp.nimbushealth.com` originating from external public IPs `136.144.33.18` and `193.36.225.245`.

### 2. Noise Ruled Out
- **OneDrive Update Cleanup:** Repeated 4-command bursts of `cmd.exe /q /c del /q` and `rmdir /s /q` on `nh-wks-bill-01` (March 10 at 5:55 AM and 7:29 AM; March 11 at 9:48 AM) targeting `C:\Users\j.morris\AppData\Local\Microsoft\OneDrive\` (`OneDriveSetup.exe` and older version folders `19.043.0304.0013`, `21.220.1024.0005`, `26.026.0209.0004`, `26.032.0217.0003`) were confirmed as routine automated OneDrive self-update cleanup rather than attacker activity.
- **Baseline Billing Script:** Scheduled `cscript.exe` executions (`C:\scripts\billing-baseline.vbs`) generating `pending_claim_CLM-*.csv` files in `\\NH-FS-01\Billing\2026-03\Pending\` were identified as normal baseline workflow activity.

### 3. Out-of-Role Billing & Audit Trail Tampering (March 11, 2026)
- **8:10:57 AM - 8:11:10 AM:** `j.morris` accessed `C:\Shares\Billing\2026-03\Approved\` (sign-off stage outside a submitter's role), opened `approved_pending_invoice_INV-664215_20260310.txt`, and modified it on `nh-fs-01`.
- **8:11:34 AM - 8:12:16 AM:** Created `New Text Document.txt` inside `C:\Shares\Billing\2026-03\Approved\`, renamed it to `approved_pending_invoice_INV-773221_20260311.txt` (with no corresponding pending submission in `Pending`), and modified it.
- **8:12:29 AM - 8:12:59 AM:** Opened and modified `C:\Shares\Billing\2026-03\Reconciliation\billing_reconciliation_20260311.txt`.
- **8:13:12 AM - 8:13:59 AM:** Opened and modified the workflow audit log `C:\Shares\Billing\2026-03\AuditTrail\review_audit_20260311.txt`.

### 4. Local & Share Discovery (March 11, 2026)
- **8:42 AM - 8:44 AM (`cmd.exe` on `nh-wks-bill-01`):** The operator ran a deliberate sequence of native discovery commands:
  1. `whoami`
  2. `hostname`
  3. `net use`
  4. `net view`
  5. `net view \\NH-FS-01`

### 5. HR/Payroll Access & Disguised Staging (March 11, 2026)
- **8:49:56 AM - 9:00:06 AM:** `j.morris` browsed HR shares outside billing duties, opening files in `Compensation` (`compensation_change_log_20260310`, `merit_increase_review_20260309`), `Payroll` (`temp_payroll_review_jmorris_20260311.txt`), and `Awards` (`quarterly_awards_shortlist_20260310`).
- **9:01:47 AM:** Copied `temp_payroll_review_jmorris_20260311.txt.txt` into `C:\Shares\Billing\2026-03\Exceptions\`.
- **9:02:01 AM:** Renamed the file to `payroll_exception_reference_20260311.txt.txt` to disguise it as a routine billing exception.

### 6. Internal Recon, Lateral Movement & Final Collection (March 11, 2026)
- **9:16 AM - 9:20 AM (`powershell.exe` on `nh-wks-bill-01`):** Ran `"net.exe" view`, `"net.exe" view /domain:nimbus`, `"ARP.EXE" -a`, and `"nslookup.exe"` against `10.1.0.233`, `10.1.0.234`, `10.1.0.235`, `10.1.7.255`, `224.0.0.22`, and `10.1.0.1`.
- **9:25 AM - 9:36 AM (`cmd.exe` on `nh-wks-bill-01`):** Launched RDP (`mstsc`) toward `10.1.0.235` (9:25 AM), `10.1.0.233` (9:26 AM), and `10.1.0.234` (9:36 AM).
- **Onward Sessions Opened:**
  - `nh-wks-it-01.corp.nimbushealth.com` (9:27:11 AM)
  - `nh-fs-01.corp.nimbushealth.com` (9:36:56 AM)
- **9:37 AM (`powershell.exe` on `nh-fs-01`):** Checked permissions and shares with `"whoami.exe" /groups` and `"net.exe" share`.
- **9:40:08 AM - 9:40:13 AM (on `nh-fs-01`):** Copied and opened another employee's payroll review (`C:\Users\j.morris\Documents\payroll_review_dpatel_20260311.txt`, belonging to `d.patel`).

---

## Root Cause & Risk Assessment

The primary control failure is a lack of **Least Privilege**. A billing submissions account had write access to the `Approved` sign-off folder, `Reconciliation`, and `AuditTrail`, read access to HR and Payroll shares, and RDP logon rights to both an IT workstation (`nh-wks-it-01`) and the file server (`nh-fs-01`). Combined with externally exposed RDP, valid credentials alone were enough for an attacker to commit invoice fraud, alter audit records, and collect sensitive employee payroll data without deploying malware or exploiting a software vulnerability.

---

## Recommended Remediation

1. **Contain the Account:** Force a password reset for `j.morris`, revoke active sessions, and review how credentials were exposed.
2. **Lock Down External RDP:** Disable direct external RDP access to internal workstations and servers; require VPN with MFA for any remote access.
3. **Enforce Least Privilege & Separation of Duties:**
   - Restrict billing submitters to `Pending` only; make `Approved` and `AuditTrail` read-only or restricted to reviewers/admins.
   - Remove billing accounts from HR, Compensation, Awards, and Payroll shares.
   - Restrict RDP logon rights on `nh-fs-01` and `nh-wks-it-01` to authorized IT administrators.
4. **Integrity Review & Cleanup:**
   - Audit `approved_pending_invoice_INV-664215_20260310.txt`, `approved_pending_invoice_INV-773221_20260311.txt`, `billing_reconciliation_20260311.txt`, and `review_audit_20260311.txt` for unauthorized financial changes.
   - Remove staged payroll copies (`payroll_exception_reference_20260311.txt.txt` in Billing Exceptions and `payroll_review_dpatel_20260311.txt` in `j.morris`'s Documents on `nh-fs-01`) after preserving evidence.
