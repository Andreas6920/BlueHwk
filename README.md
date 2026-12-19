<div align="center">

<img src="assets/bluehwk-logo.png" width="400" alt="BlueHwk — Quick Endpoint Investigation Tool" />


## BlueHwk: A rapid Windows incident investigation toolkit

<br/>

[![Platform](https://img.shields.io/badge/platform-Windows-0078D4?style=for-the-badge&logo=windows&logoColor=white)](https://www.microsoft.com/windows)
[![Shell](https://img.shields.io/badge/shell-Windows%20PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](https://learn.microsoft.com/powershell/)

<br/>

<h2>Open the tool in one PowerShell command</h2>

```powershell
irm https://raw.githubusercontent.com/Andreas6920/BlueHwk/main/BlueHwk.ps1 | iex
```

</div>
<br/>
<h2>Introduction to Bluehwk</h2>

BlueHwk is a PowerShell toolkit for investigating potentially suspicious activity on Windows endpoints. With a single-line PowerShell command, you can launch BlueHwk and access tools to review active network connections, inspect startup persistence, and assess file reputation. Results are displayed directly in the terminal and collected in easy-to-read CSV files in a dated folder on your Desktop, ready to transfer to another computer for further investigation.

## Quick Triage

Open `[1] Processes & Persistence`, `[2] Network Information`, `[3] Event Log Analysis`, `[4] User & Account Information`, or `[5] System Information`. Choose `[0]` to return to the main menu or exit. Items marked `(planned)` do not run any scripts. Deep Triage and Hardening are currently placeholders.

### Network Information

Network Information shows network interfaces, established TCP connections, and the DNS client cache. Connections include process information when available. These are snapshots; DNS cache entries cannot reliably identify the process that requested them, and process IDs can be reused.

Firewall profiles show the effective Windows Firewall settings. The routing table is an active IPv4/IPv6 snapshot; the hosts file view excludes blank lines and comments.

The established TCP connections option automatically checks unique public remote IP addresses through AbuseIPDB when an API key is available. If no key is available, it displays a warning and omits the AbuseIPDB columns. Private, loopback, and other special-purpose addresses are excluded from online checks. Investigation results are saved under the `Network` log folder and may contain sensitive addresses, command lines, and DNS names. Tools do not create CSV logs.

### Processes & Persistence

Running processes and Processes with indicators collect process paths, command lines, parent processes, signatures, SHA256 hashes, and established TCP connections where available. Results are saved under `Process`. Indicators are leads, not proof of malicious activity; inaccessible information, short-lived processes, and PID reuse can limit the results. Command lines and network addresses may contain sensitive information.

The process scan does not perform VirusTotal lookups or upload files. To check a particular SHA256, use VirusTotal file lookup under Tools. Process Explorer downloads the portable tool from Microsoft Sysinternals, verifies its executable signature, and starts it from the Desktop. VirusTotal integration in Process Explorer is controlled separately by the user and may transmit information to VirusTotal; review its prompts and terms before enabling it.

Scheduled tasks (enabled logon or startup triggers), Services (automatic startup), and Startup items run separately and save CSV files under `Persistence`. Startup items automatically checks executable hashes with VirusTotal when `VT_LOOKUP` or `VIRUSTOTAL_API_KEY` is configured. Otherwise the scan stays local. Task and service inventory is read-only; unavailable data may be reported as warnings.

## Isolation

Use `[20]` for Internet isolation, `[22]` to remove those rules, and `[23]` / `[24]` to block or unblock individual IP addresses. Address input accepts a single IP, a comma-separated list, or a CSV/TXT file containing IPs separated by commas or newlines; a single-column CSV may optionally start with `IPAddress`. Blocking uses confirmed inbound and outbound Windows Firewall rules owned by BlueHwk and requires enabled firewall profiles that permit local rules. Restoring removes only the corresponding BlueHwk rules, not other firewall policies.

For standalone use, load `Start-NetworkConnection.ps1` before `Stop-NetworkConnection.ps1`; it supplies their shared address and rule helpers. The menu loads and caches the restore script before blocking so it remains available in the same session after isolation.

Internet isolation uses the Windows Firewall `Internet` address keyword. It can interrupt remote access and is not guaranteed to block traffic through local proxies, VPNs, or other bypasses; independently verify containment. Keep the BlueHwk session open to use its restore action. If the session is lost and the remote launcher is unavailable, an administrator can remove only the isolation rules locally:

```powershell
Get-NetFirewallRule -PolicyStore PersistentStore -Name 'BlueHwk-NetworkResponse-Internet-Inbound','BlueHwk-NetworkResponse-Internet-Outbound' | Where-Object {$_.Group -eq 'BlueHwk Network Response'} | Remove-NetFirewallRule
```

## Eradication

The Eradication section downloads HitmanPro, Malwarebytes, or Emsisoft Emergency Kit to the Desktop. HitmanPro and Emsisoft Emergency Kit are signature-checked and started after download. Malwarebytes is download-only. Existing files are not overwritten.

## In Progress

BlueHwk is being expanded to download third-party tools for further investigation, malware removal, and other security-focused tasks. Full network containment with an exception for a direct tunnel to a designated second PC remains in development.
