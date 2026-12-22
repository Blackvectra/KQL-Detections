# KQL Detections

Microsoft Defender XDR and Sentinel detections by Matthew Levorson, plus one exposure query.

This repository holds only the detections in use or planned for use, and is the source for detections.ai.

> **Status:** these are drafts or in testing. Only *CVE Exposure and Fix List* is recorded as tested on a live tenant
> (2026-12-14). Review and test everything else before you rely on it.

## Contents

### Detections

| Query | Severity | ATT&CK | Tables |
|---|---|---|---|
| [Mass file encryption or ransom note drop](detections/ransomware-mass-encryption-or-note.kql) | Critical | T1486 | `DeviceFileEvents` |
| [Shadow copy, backup or recovery deletion](detections/ransomware-recovery-deletion.kql) | High | T1490 | `DeviceProcessEvents` |
| [Defender disabled or event logs cleared](detections/ransomware-defense-impairment.kql) | High | T1685, T1685.001, T1685.005, T1688 | `DeviceProcessEvents` |
| [LSASS, SAM or NTDS credential dumping](detections/ransomware-credential-dumping.kql) | High | T1003.001, T1003.002, T1003.003 | `DeviceProcessEvents` |
| [First-seen remote access tool](detections/ransomware-first-seen-remote-access-tool.kql) | Medium | T1219.002 | `DeviceProcessEvents` |
| [Data exfiltration tool execution](detections/ransomware-exfiltration-tool.kql) | Medium | T1567.002, T1048 | `DeviceProcessEvents` |
| [LLM API access from a script or unusual process](detections/llm-api-access-unusual-process.kql) | Medium | T1102, T1071.001, T1059 | `DeviceNetworkEvents` |

#### Microsoft 365 and Entra ID

All need a Microsoft Sentinel workspace. They ran correctly on simulated records, but are untested on a live tenant. The break-glass
query finds nothing until you set `breakGlassAccounts`.

| Query | Severity | ATT&CK | Tables |
|---|---|---|---|
| [Entra ID device code sign-in](detections/entra-device-code-signin.kql) | High | T1528, T1078.004 | `SigninLogs` |
| [Entra ID application consent or permission granted](detections/entra-app-consent-granted.kql) | Medium | T1528, T1098.003 | `AuditLogs` |
| [Entra ID credential added to an application](detections/entra-app-credential-added.kql) | High | T1098.001 | `AuditLogs` |
| [Mailbox forwarding set or mailbox access granted](detections/mailbox-forwarding-or-access-granted.kql) | High | T1114.003, T1098.002 | `OfficeActivity` |
| [Entra ID admin role assigned](detections/entra-admin-role-assigned.kql) | High | T1098.003 | `AuditLogs` |
| [Entra ID Conditional Access policy changed or deleted](detections/entra-conditional-access-weakened.kql) | High | T1556.009 | `AuditLogs` |
| [Break-glass account sign-in attempt](detections/entra-break-glass-signin.kql) | High | T1078.004 | `SigninLogs` |
| [Entra ID repeated MFA failures (prompt bombing)](detections/entra-mfa-prompt-bombing.kql) | Medium | T1621 | `SigninLogs` |

#### From nextlayersec-guides

Full notes on logic, false positives, tuning and response are linked from `source` in each `.yml`.

| Query | Severity | ATT&CK | Tables |
|---|---|---|---|
| [Mass file rename — ransomware encryption canary](detections/mass-file-rename-ransomware.kql) | Critical | T1486 | `DeviceFileEvents` |
| [Suspicious LSASS process access](detections/lsass-access-suspicious.kql) | High | T1003.001 | `DeviceEvents` |
| [Entra ID risky sign-in followed by mailbox-rule creation](detections/risky-signin-mailbox-rule.kql) | High | T1078.004, T1564.008, T1098.005 | `OfficeActivity`, `SigninLogs` |
| [Entra ID password spray](detections/entra-password-spray.kql) | High | T1110.003 | `SigninLogs` |
| [RDP from unusual source](detections/rdp-unusual-source.kql) | Medium | T1021.001 | `DeviceLogonEvents` |
| [Scheduled task created or modified by a non-installer process](detections/scheduled-task-by-non-installer.kql) | Medium | T1053.005 | `DeviceProcessEvents` |
| [PowerShell encoded command execution](detections/powershell-encoded-command.kql) | Medium | T1059.001 | `DeviceProcessEvents` |
| [Beacon-like outbound HTTPS to rare destination](detections/beaconing-rare-https.kql) | Medium | T1071.001 | `DeviceNetworkEvents` |
| [rundll32.exe with unusual command line](detections/rundll32-unusual-cmdline.kql) | Medium | T1218.011 | `DeviceProcessEvents` |
| [New Run / RunOnce key written by non-installer process](detections/runkey-persistence.kql) | Medium | T1547.001 | `DeviceRegistryEvents` |
| [Delivered inbound phish — attachment + link to credential harvester on abused free hosting](detections/attachment-link-credential-harvester.kql) | Medium | T1566.001, T1204.002, T1656 | `EmailAttachmentInfo`, `EmailEvents`, `EmailUrlInfo` |

Most of these differ from the original to fix errors or to return the columns a custom detection rule needs: see
`changed_from_source` in each `.yml`.

### Exposure query

This reads Defender Vulnerability Management tables, which have no `Timestamp` or `ReportId`, so it
cannot run as a custom detection rule.

| Query | Severity | Use |
|---|---|---|
| [CVE exposure and fix list](exposure/cve-exposure-and-fix-list.kql) | Medium | Devices exposed to chosen CVEs, or a sweep above a CVSS floor |

## Layout

Each query is a pair of files with the same name:

- `.kql`: the query, ready to paste into advanced hunting.
- `.yml`: title, severity, ATT&CK IDs, tables, author, version, and the full description with deployment,
  tuning and response notes. `id` and `version` refer to a source draft on detections.ai; `source` links to the
  original file in another repository.

## Using a query

1. In the Defender portal, open **Hunting > Advanced hunting** and confirm the tables the query needs are listed in the schema.
   Queries using `SigninLogs`, `AuditLogs` or `OfficeActivity` need a Microsoft Sentinel workspace.
2. Read the query's `.yml` and set the values at the top of the `.kql`, such as `TargetCves`, `sanctioned`,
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
