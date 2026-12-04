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

## In Progress

BlueHwk is being expanded to download third-party tools on demand for deeper investigation, malware removal, and other security-focused tasks. Network isolation is also in development, with an exception intended to preserve a direct tunnel to a designated second PC while blocking other network traffic.
