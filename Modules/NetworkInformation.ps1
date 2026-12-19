# NETWORK INFORMATION MODULE

# This module groups related network tools in a submenu so each script can also be reused by another module.
# The AbuseIPDB lookup is available directly and automatically enriches connections when a key is available.
$ConnectionColumns = @('DestinationIP', 'DestinationPort', 'State', 'PID', 'ProcessName', 'Domain', 'ISP', 'Country', 'AbusedReports', 'ConfidenceScore', 'LastReportedAt', 'AbuseLookupErr')
$RouteColumns = @('InterfaceIndex', 'DestinationPrefix', 'NextHop', 'RouteMetric', 'InterfaceMetric')
[pscustomobject]@{
    Title = 'Network Information'
    Mode = 'Menu'
    LogFolder = 'Network'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Active connections'; Type = 'Script'; Section = 'Investigate'; Status = 'Ready'; Path = 'Scripts/Get-NetStatInfo.ps1'; Function = 'Get-NetStatInfo'; Dependencies = @('Scripts/AbuseIPDB.ps1'); DisplayProperties = $ConnectionColumns; LogName = 'TCP_connections'; LogNameWhenProperty = @{Property = 'AbuseLookupStatus'; Name = 'TCP_connections_AbuseIPDB'}}
        [pscustomobject]@{Key = '2'; Title = 'DNS cache'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-DnsCache.ps1'; Function = 'Get-DnsCache'}
        [pscustomobject]@{Key = '3'; Title = 'ARP'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '4'; Title = 'IP route'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-RoutingTable.ps1'; Function = 'Get-RoutingTable'; DisplayProperties = $RouteColumns}
        [pscustomobject]@{Key = '5'; Title = 'Firewall rules'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '6'; Title = 'Firewall profiles'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-FirewallProfiles.ps1'; Function = 'Get-FirewallProfiles'; View = 'List'}
        [pscustomobject]@{Key = '7'; Title = 'RDP history'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '8'; Title = 'SMB sessions & shares'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '9'; Title = 'Network interfaces'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-HostNetInterfaces.ps1'; Function = 'Get-HostNetInterfaces'}
        [pscustomobject]@{Key = '10'; Title = 'Hosts file'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-HostsFile.ps1'; Function = 'Get-HostsFile'; View = 'Raw'; DisplayProperty = 'Entry'}
        [pscustomobject]@{Key = '20'; Title = 'AbuseIPDB lookup'; Type = 'Script'; Section = 'Tools'; Status = 'Ready'; Path = 'Scripts/AbuseIPDB.ps1'; Function = 'Start-AbuseIPDBLookup'; Prompt = 'IpAddress'; NoLog = $true}
    )
}