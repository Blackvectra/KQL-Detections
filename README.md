# KQL Detections

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/website-nextlayersec.io-black.svg)](https://nextlayersec.io)

KQL detections for Microsoft Sentinel and Microsoft Defender XDR, built for small and mid-sized organizations on
Microsoft 365 Business Premium. They focus on account takeover, mailbox abuse, data theft, risky admin changes and ransomware.

Every query is a single `.kql` file. The comments at the top explain what it finds, which license and tables it needs,
and, for most, what normal activity can trigger it and how to respond.

> [!IMPORTANT]
> Only the CVE query has been run on a live tenant (2026-12-14). The detections have only
> been run in a test emulator, most of them against sample data. Run each one by hand and review its results before you turn it into an alert.

**Contents:** [Which folder to use](#which-folder-to-use) · [Detections](#detections) · [Getting started](#getting-started) ·
[Reading the results](#reading-the-results) · [Contributing](#contributing)

## Which folder to use

| Folder | Queries | What the tenant needs |
|---|---|---|
| [`business-premium/`](business-premium) | 19 | Microsoft 365 Business Premium. The detections also need a Microsoft Sentinel workspace; the CVE query does not. |
| [`plan-2/`](plan-2) | 20 | Defender for Endpoint Plan 2, Defender for Office 365 Plan 2 or Entra ID P2, depending on the query. |

Business Premium does not include Plan 2 of these products. Sentinel is billed separately through Azure. Exchange, SharePoint and
Teams activity is free to ingest; Entra ID sign-in and audit logs are charged by volume.

## Detections

### Business Premium

#### Mailbox

| Detection | Severity | ATT&CK |
|---|---|---|
| [Suspicious inbox rule created or changed](business-premium/mailbox-suspicious-inbox-rule.kql) | Medium | [T1564.008](https://attack.mitre.org/techniques/T1564/008/), [T1114.003](https://attack.mitre.org/techniques/T1114/003/) |
| [Mailbox forwarding set or mailbox access granted](business-premium/mailbox-forwarding-or-access-granted.kql) | High | [T1114.003](https://attack.mitre.org/techniques/T1114/003/), [T1098.002](https://attack.mitre.org/techniques/T1098/002/) |

#### Files and audit logging

| Detection | Severity | ATT&CK |
|---|---|---|
| [Mass download from SharePoint or OneDrive](business-premium/sharepoint-mass-download.kql) | Medium | [T1213.002](https://attack.mitre.org/techniques/T1213/002/), [T1530](https://attack.mitre.org/techniques/T1530/) |
| [Files shared externally or by anonymous link](business-premium/sharepoint-external-sharing.kql) | Medium | [T1537](https://attack.mitre.org/techniques/T1537/) |
| [Microsoft 365 audit logging turned off or bypassed](business-premium/m365-audit-logging-disabled.kql) | High | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) |

#### Entra ID changes

| Detection | Severity | ATT&CK |
|---|---|---|
| [New MFA method registered](business-premium/entra-mfa-method-registered.kql) | Medium | [T1098.005](https://attack.mitre.org/techniques/T1098/005/), [T1556.006](https://attack.mitre.org/techniques/T1556/006/) |
| [Entra ID application consent or permission granted](business-premium/entra-app-consent-granted.kql) | Medium | [T1528](https://attack.mitre.org/techniques/T1528/), [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| [Entra ID credential added to an application](business-premium/entra-app-credential-added.kql) | High | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) |
| [Entra ID admin role assigned](business-premium/entra-admin-role-assigned.kql) | High | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| [Entra ID Conditional Access policy changed or deleted](business-premium/entra-conditional-access-weakened.kql) | High | [T1556.009](https://attack.mitre.org/techniques/T1556/009/) |
| [Domain federation or trust changed](business-premium/entra-domain-federation-changed.kql) | High | [T1484.002](https://attack.mitre.org/techniques/T1484/002/) |
| [Account or guest created by an unusual account](business-premium/entra-account-created-unusual-admin.kql) | Medium | [T1136.003](https://attack.mitre.org/techniques/T1136/003/) |
| [Burst of accounts disabled, deleted or reset](business-premium/entra-account-lockout-burst.kql) | High | [T1531](https://attack.mitre.org/techniques/T1531/) |

#### Entra ID sign-ins

| Detection | Severity | ATT&CK |
|---|---|---|
| [Break-glass account sign-in attempt](business-premium/entra-break-glass-signin.kql) | High | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| [Entra ID device code sign-in](business-premium/entra-device-code-signin.kql) | High | [T1528](https://attack.mitre.org/techniques/T1528/), [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| [Entra ID password spray](business-premium/entra-password-spray.kql) | High | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| [Entra ID repeated MFA failures (prompt bombing)](business-premium/entra-mfa-prompt-bombing.kql) | Medium | [T1621](https://attack.mitre.org/techniques/T1621/) |
| [Sign-in session reused from a new country or system](business-premium/entra-session-new-location.kql) | Medium | [T1539](https://attack.mitre.org/techniques/T1539/), [T1550.004](https://attack.mitre.org/techniques/T1550/004/) |

#### Exposure

[Vulnerability Management: CVE Exposure and Fix List](business-premium/cve-exposure-and-fix-list.kql) lists devices exposed to the CVEs you name, or everything above a CVSS score.
Run it by hand; it cannot be an alert rule.

### Plan 2

#### Ransomware

| Detection | Severity | ATT&CK |
|---|---|---|
| [Mass file encryption or ransom note drop](plan-2/ransomware-mass-encryption-or-note.kql) | Critical | [T1486](https://attack.mitre.org/techniques/T1486/) |
| [Shadow copy, backup or recovery deletion](plan-2/ransomware-recovery-deletion.kql) | High | [T1490](https://attack.mitre.org/techniques/T1490/) |
| [Defender disabled or event logs cleared](plan-2/ransomware-defense-impairment.kql) | High | [T1685](https://attack.mitre.org/techniques/T1685/), [T1685.001](https://attack.mitre.org/techniques/T1685/001/), [T1685.005](https://attack.mitre.org/techniques/T1685/005/), [T1688](https://attack.mitre.org/techniques/T1688/) |
| [LSASS, SAM or NTDS credential dumping](plan-2/ransomware-credential-dumping.kql) | High | [T1003.001](https://attack.mitre.org/techniques/T1003/001/), [T1003.002](https://attack.mitre.org/techniques/T1003/002/), [T1003.003](https://attack.mitre.org/techniques/T1003/003/) |
| [First-seen remote access tool](plan-2/ransomware-first-seen-remote-access-tool.kql) | Medium | [T1219.002](https://attack.mitre.org/techniques/T1219/002/) |
| [Data exfiltration tool execution](plan-2/ransomware-exfiltration-tool.kql) | Medium | [T1567.002](https://attack.mitre.org/techniques/T1567/002/), [T1048](https://attack.mitre.org/techniques/T1048/) |

#### Endpoint and network

| Detection | Severity | ATT&CK |
|---|---|---|
| [Suspicious LSASS process access](plan-2/lsass-access-suspicious.kql) | High | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) |
| [PowerShell encoded command execution](plan-2/powershell-encoded-command.kql) | Medium | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) |
| [rundll32.exe with unusual command line](plan-2/rundll32-unusual-cmdline.kql) | Medium | [T1218.011](https://attack.mitre.org/techniques/T1218/011/) |
| [Scheduled task created or modified by a non-installer process](plan-2/scheduled-task-by-non-installer.kql) | Medium | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) |
| [Run or RunOnce key written by a non-installer process](plan-2/runkey-persistence.kql) | Medium | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) |
| [RDP from an unusual source](plan-2/rdp-unusual-source.kql) | Medium | [T1021.001](https://attack.mitre.org/techniques/T1021/001/) |
| [Beacon-like HTTPS to a rare destination](plan-2/beaconing-rare-https.kql) | Medium | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) |
| [LLM API access from a script or unusual process](plan-2/llm-api-access-unusual-process.kql) | Medium | [T1102](https://attack.mitre.org/techniques/T1102/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/), [T1059](https://attack.mitre.org/techniques/T1059/) |
| [Burst of discovery commands on one device](plan-2/discovery-command-burst.kql) | Medium | [T1033](https://attack.mitre.org/techniques/T1033/), [T1087](https://attack.mitre.org/techniques/T1087/), [T1069](https://attack.mitre.org/techniques/T1069/), [T1082](https://attack.mitre.org/techniques/T1082/), [T1016](https://attack.mitre.org/techniques/T1016/), [T1018](https://attack.mitre.org/techniques/T1018/), [T1482](https://attack.mitre.org/techniques/T1482/) |
| [Remote execution through PsExec, WMI or a service](plan-2/remote-execution-psexec-wmi.kql) | Medium | [T1047](https://attack.mitre.org/techniques/T1047/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1021.002](https://attack.mitre.org/techniques/T1021/002/) |

#### Email and identity

| Detection | Severity | ATT&CK |
|---|---|---|
| [Delivered phish with an attachment and a credential harvester link](plan-2/attachment-link-credential-harvester.kql) | Medium | [T1566.001](https://attack.mitre.org/techniques/T1566/001/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1684.001](https://attack.mitre.org/techniques/T1684/001/) |
| [Risky sign-in followed by an inbox rule change](plan-2/risky-signin-mailbox-rule.kql) | High | [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1564.008](https://attack.mitre.org/techniques/T1564/008/), [T1114.003](https://attack.mitre.org/techniques/T1114/003/) |
| [One Entra ID session used from two places](plan-2/entra-session-two-places.kql) | Medium | [T1550.004](https://attack.mitre.org/techniques/T1550/004/), [T1539](https://attack.mitre.org/techniques/T1539/) |
| [Technician sign-in from a new country, client or risky session](plan-2/entra-technician-unusual-signin.kql) | High | [T1199](https://attack.mitre.org/techniques/T1199/), [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

## Getting started

1. **Connect the data.** For the Business Premium detections, connect Microsoft 365 (Exchange and SharePoint) and Microsoft Entra ID
   to a Sentinel workspace. Include non-interactive sign-in logs if you want full coverage of session reuse.
2. **Open the query** in Sentinel **Logs**, or in **Advanced hunting** in the Defender portal.
3. **Set the values at the top.** The ones that matter most:

   | Query | Value | If you skip it |
   |---|---|---|
   | [Break-glass account sign-in attempt](business-premium/entra-break-glass-signin.kql) | `breakGlassAccounts` | It finds nothing |
   | [RDP from an unusual source](plan-2/rdp-unusual-source.kql) | `adminSubnets`, `jumpHosts` | Unexpected internal sources are not reported |
   | [First-seen remote access tool](plan-2/ransomware-first-seen-remote-access-tool.kql) | `sanctioned` | Your own support tools are reported |
   | [Technician sign-in from a new country, client or risky session](plan-2/entra-technician-unusual-signin.kql) | `watchedAccounts` | Every member account is checked, not just technicians |
   | [Entra ID password spray](business-premium/entra-password-spray.kql) | `distinctUserThreshold` | Tenants with fewer than 10 users are never reported |
   | [Files shared externally or by anonymous link](business-premium/sharepoint-external-sharing.kql) | `trustedDomains` | Large shares to regular partners are reported |
   | [Burst of accounts disabled, deleted or reset](business-premium/entra-account-lockout-burst.kql) | `minUsers` | Fewer than 5 users in an hour are never reported |

4. **Run it over recent data** and work through the results until you know what normal looks like.
5. **Create the rule:** an analytics rule in Sentinel, or a custom detection rule in Defender. Match `lookback` to how
   often it runs.

## Reading the results

- **"Failed to resolve table" means not assessed, not clean.** The tenant lacks the license, product or data connector.
- **No results does not prove nothing happened.** A query sees only connected logs and onboarded devices.

## Contributing

Corrections and tuning suggestions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), and report security problems
through [SECURITY.md](SECURITY.md).

## Author

Matthew Levorson, [NextLayerSec](https://nextlayersec.io). Longer write-ups are in
[nextlayersec-guides](https://github.com/Blackvectra/nextlayersec-guides).

The backup and recovery deletion query is adapted from the detections.ai community rule "Ransomware Recovery Inhibition via
Built-in Utilities".

## License

[MIT](LICENSE). Provided as is, without warranty.
