<#

# Netstat
    modul med netstat, kombineret med abuseipdb

# Proxy, DNS, HOSTS, IFEO
    netsh winhttp show proxy
    Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" | Select ProxyEnable,ProxyServer
    Get-Content $env:WINDIR\System32\drivers\etc\hosts | Where {$_ -notmatch '^#' -and $_ -match '\S'}
    Get-Item "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" -ErrorAction SilentlyContinue

# ip config
    ipconfig /all

# Route print
    route print >> C:\IR\pre.txt

#  Windows Firewall
    Get-NetFirewallProfile | Format-List | Out-File C:\IR\fw_before.txt

# DNS queries?

#>