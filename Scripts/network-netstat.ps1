<#

# NETWORK ANALYSIS NOTES

    # Draft ideas only: this file is currently a comment block and does not execute any of the commands below.
    # The planned network analyzer may combine local connection information with reputation lookups such as AbuseIPDB.

# Proxy, DNS, hosts-file entries, and Image File Execution Options (IFEO) to review
    netsh winhttp show proxy
    Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" | Select ProxyEnable,ProxyServer
    Get-Content $env:WINDIR\System32\drivers\etc\hosts | Where {$_ -notmatch '^#' -and $_ -match '\S'}
    Get-Item "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" -ErrorAction SilentlyContinue

# Capture IP configuration
    ipconfig /all

# Capture the local routing table
    route print >> C:\IR\pre.txt

# Capture the active Windows Firewall profile settings
    Get-NetFirewallProfile | Format-List | Out-File C:\IR\fw_before.txt

# Consider adding DNS query history or resolver telemetry when its source and retention are defined.

#>