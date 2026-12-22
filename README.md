# KQL Detections

Microsoft Sentinel and Defender XDR detections by Matthew Levorson, built mainly for Microsoft 365 Business Premium.

This repository holds only the detections in use or planned for use, and is the source for detections.ai.

> **Status:** these are drafts or in testing. Only *CVE Exposure and Fix List* is recorded as tested on a live tenant
> (2026-12-14). Review and test everything else before you rely on it.

## Contents

Folders are split by the license a query needs. Each query also states it under `Requires`.

| Folder | Use it when the tenant has |
|---|---|
| `business-premium/` | Microsoft 365 Business Premium. The detections also need a Microsoft Sentinel workspace; the CVE query does not. |
| `plan-2/` | Plan 2 licenses: Defender for Endpoint, Defender for Office 365 or Entra ID, as listed below. |

**Untested**, **Draft** and **Testing** all mean not yet validated on a live tenant.

### Business Premium

#### Mailbox

Needs the Microsoft 365 connector (Exchange) in Sentinel.

| Query | Severity | Status | ATT&CK | Tables |
|---|---|---|---|---|
| [Suspicious inbox rule created or changed](business-premium/mailbox-suspicious-inbox-rule.kql) | Medium | Untested | T1564.008, T1114.003 | `OfficeActivity` |
| [Mailbox forwarding set or mailbox access granted](business-premium/mailbox-forwarding-or-access-granted.kql) | High | Untested | T1114.003, T1098.002 | `OfficeActivity` |

#### Entra ID changes

Needs Entra ID audit logs in Sentinel.

| Query | Severity | Status | ATT&CK | Tables |
|---|---|---|---|---|
| [New MFA method registered](business-premium/entra-mfa-method-registered.kql) | Medium | Untested | T1098.005, T1556.006 | `AuditLogs`, `SigninLogs` |
| [Entra ID application consent or permission granted](business-premium/entra-app-consent-granted.kql) | Medium | Untested | T1528, T1098.003 | `AuditLogs` |
| [Entra ID credential added to an application](business-premium/entra-app-credential-added.kql) | High | Untested | T1098.001 | `AuditLogs` |
| [Entra ID admin role assigned](business-premium/entra-admin-role-assigned.kql) | High | Untested | T1098.003 | `AuditLogs` |
| [Entra ID Conditional Access policy changed or deleted](business-premium/entra-conditional-access-weakened.kql) | High | Untested | T1556.009 | `AuditLogs` |

#### Entra ID sign-ins

Needs Entra ID sign-in logs in Sentinel. The break-glass query finds nothing until you set `breakGlassAccounts`.

| Query | Severity | Status | ATT&CK | Tables |
|---|---|---|---|---|
| [Break-glass account sign-in attempt](business-premium/entra-break-glass-signin.kql) | High | Untested | T1078.004 | `SigninLogs` |
| [Entra ID device code sign-in](business-premium/entra-device-code-signin.kql) | High | Untested | T1528, T1078.004 | `SigninLogs` |
| [Entra ID password spray](business-premium/entra-password-spray.kql) | High | Testing | T1110.003 | `SigninLogs` |
| [Entra ID repeated MFA failures (prompt bombing)](business-premium/entra-mfa-prompt-bombing.kql) | Medium | Untested | T1621 | `SigninLogs` |

#### Exposure

Run by hand. Its tables have no `Timestamp` or `ReportId`, so it cannot be a custom detection rule.

| Query | Severity | Use |
|---|---|---|
| [Vulnerability Management: CVE Exposure and Fix List](business-premium/cve-exposure-and-fix-list.kql) | Medium | Devices exposed to chosen CVEs, or a sweep above a CVSS floor |

### Plan 2

#### Ransomware

Needs Defender for Endpoint Plan 2.

| Query | Severity | Status | ATT&CK | Tables |
|---|---|---|---|---|
| [Ransomware Impact: Mass File Encryption or Ransom Note Drop](plan-2/ransomware-mass-encryption-or-note.kql) | Critical | Draft | T1486 | `DeviceFileEvents` |
| [Ransomware Precursor: Shadow Copy, Backup or Recovery Deletion](plan-2/ransomware-recovery-deletion.kql) | High | Draft | T1490 | `DeviceProcessEvents` |
| [Ransomware Precursor: Defender Disabled or Event Logs Cleared](plan-2/ransomware-defense-impairment.kql) | High | Draft | T1685, T1685.001, T1685.005, T1688 | `DeviceProcessEvents` |
| [Ransomware Precursor: LSASS, SAM or NTDS Credential Dumping](plan-2/ransomware-credential-dumping.kql) | High | Draft | T1003.001, T1003.002, T1003.003 | `DeviceProcessEvents` |
| [Ransomware Precursor: First-Seen Remote Access Tool](plan-2/ransomware-first-seen-remote-access-tool.kql) | Medium | Draft | T1219.002 | `DeviceProcessEvents` |
| [Ransomware Precursor: Data Exfiltration Tool Execution](plan-2/ransomware-exfiltration-tool.kql) | Medium | Draft | T1567.002, T1048 | `DeviceProcessEvents` |

#### Endpoint and network

Needs Defender for Endpoint Plan 2.

| Query | Severity | Status | ATT&CK | Tables |
|---|---|---|---|---|
| [Suspicious LSASS process access](plan-2/lsass-access-suspicious.kql) | High | Testing | T1003.001 | `DeviceEvents` |
| [PowerShell encoded command execution](plan-2/powershell-encoded-command.kql) | Medium | Testing | T1059.001 | `DeviceProcessEvents` |
| [rundll32.exe with unusual command line](plan-2/rundll32-unusual-cmdline.kql) | Medium | Testing | T1218.011 | `DeviceProcessEvents` |
| [Scheduled task created or modified by a non-installer process](plan-2/scheduled-task-by-non-installer.kql) | Medium | Testing | T1053.005 | `DeviceProcessEvents` |
| [New Run / RunOnce key written by non-installer process](plan-2/runkey-persistence.kql) | Medium | Testing | T1547.001 | `DeviceRegistryEvents` |
| [RDP from unusual source](plan-2/rdp-unusual-source.kql) | Medium | Testing | T1021.001 | `DeviceLogonEvents` |
| [Beacon-like outbound HTTPS to rare destination](plan-2/beaconing-rare-https.kql) | Medium | Testing | T1071.001 | `DeviceNetworkEvents` |
| [AI Abuse: LLM API Access from a Script or Unusual Process](plan-2/llm-api-access-unusual-process.kql) | Medium | Draft | T1102, T1071.001, T1059 | `DeviceNetworkEvents` |

#### Email and identity

The phishing rule needs Defender for Office 365 Plan 2. The risky sign-in rule needs Entra ID P2 and Sentinel.

| Query | Severity | Status | ATT&CK | Tables |
|---|---|---|---|---|
| [Delivered inbound phish — attachment + link to credential harvester on abused free hosting](plan-2/attachment-link-credential-harvester.kql) | Medium | Testing | T1566.001, T1204.002, T1656 | `EmailAttachmentInfo`, `EmailEvents`, `EmailUrlInfo` |
| [Entra ID risky sign-in followed by mailbox-rule creation](plan-2/risky-signin-mailbox-rule.kql) | High | Testing | T1078.004, T1564.008, T1098.005 | `OfficeActivity`, `SigninLogs` |

Some queries came from nextlayersec-guides. Those link to their full notes under `Source`, and list any fixes under
`Changed from source`.

## Layout

Each query is one `.kql` file, ready to paste into advanced hunting. The comments at the top hold its title, severity,
status, required license, ATT&CK IDs, tables, author, dates and description, with deployment, tuning and response notes. `Source` links to the
original file in another repository. There are no separate metadata files.

## Using a query

1. In the Defender portal, open **Hunting > Advanced hunting** and confirm the tables the query needs are listed in the schema.
   Queries using `SigninLogs`, `AuditLogs` or `OfficeActivity` need a Microsoft Sentinel workspace.
2. Read the comments at the top of the query and set the values below them, such as `TargetCves`, `sanctioned`,
   `allowedProcesses` or `breakGlassAccounts`. In the RDP query, replace the example `adminSubnets` or it will ignore those ranges.
3. Run it and review the results for known benign activity.
4. Once the noise is acceptable, create a rule from it: a Sentinel analytics rule or a custom detection rule.

## Reading the results

- **"Failed to resolve table" means not assessed, not clean.** The tenant lacks the license or product.
- **Zero rows is not proof of absence.** Only devices onboarded to Defender are covered.
- License notes in each file reflect the author's understanding when it was written. The schema
  pane in advanced hunting shows what a given tenant actually has.

## Contributing rules

Keep this repository free of client data: no tenant IDs, client names, hostnames, user accounts or
client-specific allowlists. Do not commit indicators taken from a client case. Keep tuned values in the client's own tenant.

## Credits

- *Shadow copy, backup or recovery deletion* is adapted from the detections.ai Community rule
  "Ransomware Recovery Inhibition via Built-in Utilities".
