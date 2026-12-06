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

## Process Analyzer

The Process Analyzer lists running processes or filters for locally detected indicators. It collects process paths, command lines, parent processes, signatures, SHA256 hashes, and established TCP connections where available. Results are saved under the `Process` log folder. Indicators are leads, not proof of malicious activity; inaccessible information, short-lived processes, and PID reuse can limit the results. Command lines and network addresses may contain sensitive information.

The process scan does not perform VirusTotal lookups or upload files. To check a particular SHA256, use the existing File Analyzer. The separate Process Explorer menu option downloads the portable tool from Microsoft Sysinternals, verifies its executable signature, and starts it from a temporary directory. VirusTotal integration in Process Explorer is controlled separately by the user and may transmit information to VirusTotal; review its prompts and terms before enabling it.

## In Progress

BlueHwk is being expanded to download third-party tools for further investigation, malware removal, and other security-focused tasks. Network isolation is also in development, with an exception intended to preserve a direct tunnel to a designated second PC while blocking other network traffic.
