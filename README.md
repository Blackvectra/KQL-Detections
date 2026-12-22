# KQL Detections

Microsoft Defender XDR and Sentinel detections by Matthew Levorson, plus one exposure query.

This repository holds only the detections in use or planned for use, and is the source for detections.ai.

> **Status:** these are drafts or in testing. Only *CVE Exposure and Fix List* is recorded as tested on a live tenant
> (2026-12-14). Review and test everything else before you rely on it.

## Contents

### Detections

Status: **Untested**, **Draft** and **Testing** all mean not yet validated on a live tenant.

#### Identity (Entra ID)

All need a Microsoft Sentinel workspace. The break-glass query finds nothing until you set `breakGlassAccounts`.

| Query | Severity | Status | ATT&CK | Tables |
|---|---|---|---|---|
| [Break-glass account sign-in attempt](detections/entra-break-glass-signin.kql) | High | Untested | T1078.004 | `SigninLogs` |
| [Entra ID device code sign-in](detections/entra-device-code-signin.kql) | High | Untested | T1528, T1078.004 | `SigninLogs` |
| [Entra ID password spray](detections/entra-password-spray.kql) | High | Testing | T1110.003 | `SigninLogs` |
| [Entra ID repeated MFA failures (prompt bombing)](detections/entra-mfa-prompt-bombing.kql) | Medium | Untested | T1621 | `SigninLogs` |
| [Entra ID application consent or permission granted](detections/entra-app-consent-granted.kql) | Medium | Untested | T1528, T1098.003 | `AuditLogs` |
| [Entra ID credential added to an application](detections/entra-app-credential-added.kql) | High | Untested | T1098.001 | `AuditLogs` |
| [Entra ID admin role assigned](detections/entra-admin-role-assigned.kql) | High | Untested | T1098.003 | `AuditLogs` |
| [Entra ID Conditional Access policy changed or deleted](detections/entra-conditional-access-weakened.kql) | High | Untested | T1556.009 | `AuditLogs` |

#### Email and mailbox

The two mailbox rules need a Microsoft Sentinel workspace.

| Query | Severity | Status | ATT&CK | Tables |
|---|---|---|---|---|
| [Delivered inbound phish — attachment + link to credential harvester on abused free hosting](detections/attachment-link-credential-harvester.kql) | Medium | Testing | T1566.001, T1204.002, T1656 | `EmailAttachmentInfo`, `EmailEvents`, `EmailUrlInfo` |
| [Entra ID risky sign-in followed by mailbox-rule creation](detections/risky-signin-mailbox-rule.kql) | High | Testing | T1078.004, T1564.008, T1098.005 | `OfficeActivity`, `SigninLogs` |
| [Mailbox forwarding set or mailbox access granted](detections/mailbox-forwarding-or-access-granted.kql) | High | Untested | T1114.003, T1098.002 | `OfficeActivity` |

#### Ransomware

| Query | Severity | Status | ATT&CK | Tables |
|---|---|---|---|---|
| [Ransomware Impact: Mass File Encryption or Ransom Note Drop](detections/ransomware-mass-encryption-or-note.kql) | Critical | Draft | T1486 | `DeviceFileEvents` |
| [Ransomware Precursor: Shadow Copy, Backup or Recovery Deletion](detections/ransomware-recovery-deletion.kql) | High | Draft | T1490 | `DeviceProcessEvents` |
| [Ransomware Precursor: Defender Disabled or Event Logs Cleared](detections/ransomware-defense-impairment.kql) | High | Draft | T1685, T1685.001, T1685.005, T1688 | `DeviceProcessEvents` |
| [Ransomware Precursor: LSASS, SAM or NTDS Credential Dumping](detections/ransomware-credential-dumping.kql) | High | Draft | T1003.001, T1003.002, T1003.003 | `DeviceProcessEvents` |
| [Ransomware Precursor: First-Seen Remote Access Tool](detections/ransomware-first-seen-remote-access-tool.kql) | Medium | Draft | T1219.002 | `DeviceProcessEvents` |
| [Ransomware Precursor: Data Exfiltration Tool Execution](detections/ransomware-exfiltration-tool.kql) | Medium | Draft | T1567.002, T1048 | `DeviceProcessEvents` |

#### Endpoint and network

| Query | Severity | Status | ATT&CK | Tables |
|---|---|---|---|---|
| [Suspicious LSASS process access](detections/lsass-access-suspicious.kql) | High | Testing | T1003.001 | `DeviceEvents` |
| [PowerShell encoded command execution](detections/powershell-encoded-command.kql) | Medium | Testing | T1059.001 | `DeviceProcessEvents` |
| [rundll32.exe with unusual command line](detections/rundll32-unusual-cmdline.kql) | Medium | Testing | T1218.011 | `DeviceProcessEvents` |
| [Scheduled task created or modified by a non-installer process](detections/scheduled-task-by-non-installer.kql) | Medium | Testing | T1053.005 | `DeviceProcessEvents` |
| [New Run / RunOnce key written by non-installer process](detections/runkey-persistence.kql) | Medium | Testing | T1547.001 | `DeviceRegistryEvents` |
| [RDP from unusual source](detections/rdp-unusual-source.kql) | Medium | Testing | T1021.001 | `DeviceLogonEvents` |
| [Beacon-like outbound HTTPS to rare destination](detections/beaconing-rare-https.kql) | Medium | Testing | T1071.001 | `DeviceNetworkEvents` |
| [AI Abuse: LLM API Access from a Script or Unusual Process](detections/llm-api-access-unusual-process.kql) | Medium | Draft | T1102, T1071.001, T1059 | `DeviceNetworkEvents` |

Some came from nextlayersec-guides. Those link to their full notes under `Source`, and list any fixes under
`Changed from source`.

### Exposure query

This reads Defender Vulnerability Management tables, which have no `Timestamp` or `ReportId`, so it
cannot run as a custom detection rule.

| Query | Severity | Use |
|---|---|---|
| [Vulnerability Management: CVE Exposure and Fix List](exposure/cve-exposure-and-fix-list.kql) | Medium | Devices exposed to chosen CVEs, or a sweep above a CVSS floor |

## Layout

Each query is one `.kql` file, ready to paste into advanced hunting. The comments at the top hold its title, severity,
status, ATT&CK IDs, tables, author, dates and description, with deployment, tuning and response notes. `Source` links to the
original file in another repository. There are no separate metadata files.

## Using a query

1. In the Defender portal, open **Hunting > Advanced hunting** and confirm the tables the query needs are listed in the schema.
   Queries using `SigninLogs`, `AuditLogs` or `OfficeActivity` need a Microsoft Sentinel workspace.
2. Read the comments at the top of the query and set the values below them, such as `TargetCves`, `sanctioned`,
   `allowedProcesses` or `breakGlassAccounts`. In the RDP query, replace the example `adminSubnets` or it will ignore those ranges.
3. Run it and review the results for known benign activity.
4. For files in `detections/`, create a custom detection rule once the noise is acceptable.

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
