# NETWORK INFORMATION MODULE

# This module groups related network tools in a submenu so each script can also be reused by another module.
# The AbuseIPDB lookup is available directly and automatically enriches connections when a key is available.
$ConnectionColumns = @('DestinationIP', 'DestinationPort', 'State', 'PID', 'ProcessName', 'Domain', 'ISP', 'Country', 'AbusedReports', 'ConfidenceScore', 'LastReportedAt', 'AbuseLookupErr')
$RouteColumns = @('InterfaceIndex', 'DestinationPrefix', 'NextHop', 'RouteMetric', 'InterfaceMetric')
$FirewallColumns = @('DisplayName', 'Direction', 'Action', 'Profile', 'Protocol', 'LocalPort', 'RemoteAddress', 'Program')
$RdpGroups = @(
    [pscustomobject]@{Property = 'Incoming'; Title = 'Incoming RDP (this host)'; LogName = 'RDP_incoming'}
    [pscustomobject]@{Property = 'Outgoing'; Title = 'Outgoing RDP (Remote Desktop client history)'; LogName = 'RDP_outgoing'}
)
$SmbGroups = @(
    [pscustomobject]@{Property = 'Shares'; Title = 'SMB shares'; LogName = 'SMB_shares'}
    [pscustomobject]@{Property = 'Sessions'; Title = 'Incoming SMB sessions'; LogName = 'SMB_sessions'}
    [pscustomobject]@{Property = 'Connections'; Title = 'Outgoing SMB connections'; LogName = 'SMB_connections'}
)
[pscustomobject]@{
    Title = 'Network Information'
    Mode = 'Menu'
    LogFolder = 'Network'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Active connections'; Type = 'Script'; Section = 'Investigate'; Status = 'Ready'; Path = 'Scripts/Get-NetStatInfo.ps1'; Function = 'Get-NetStatInfo'; Dependencies = @('Scripts/AbuseIPDB.ps1'); DisplayProperties = $ConnectionColumns; LogName = 'TCP_connections'; LogNameWhenProperty = @{Property = 'AbuseLookupStatus'; Name = 'TCP_connections_AbuseIPDB'}}
        [pscustomobject]@{Key = '2'; Title = 'DNS cache'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-DnsCache.ps1'; Function = 'Get-DnsCache'}
        [pscustomobject]@{Key = '3'; Title = 'ARP'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-ArpCache.ps1'; Function = 'Get-ArpCache'; LogName = 'ARP_cache'}
        [pscustomobject]@{Key = '4'; Title = 'IP route'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-RoutingTable.ps1'; Function = 'Get-RoutingTable'; DisplayProperties = $RouteColumns}
        [pscustomobject]@{Key = '5'; Title = 'Firewall rules'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-FirewallRules.ps1'; Function = 'Get-FirewallRules'; DisplayProperties = $FirewallColumns; LogName = 'Firewall_rules'}
        [pscustomobject]@{Key = '6'; Title = 'Firewall profiles'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-FirewallProfiles.ps1'; Function = 'Get-FirewallProfiles'; View = 'List'}
        [pscustomobject]@{Key = '7'; Title = 'RDP history'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-RdpHistory.ps1'; Function = 'Get-RdpHistory'; ResultGroups = $RdpGroups}
        [pscustomobject]@{Key = '8'; Title = 'SMB sessions & shares'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-SmbOverview.ps1'; Function = 'Get-SmbOverview'; ResultGroups = $SmbGroups}
        [pscustomobject]@{Key = '9'; Title = 'Network interfaces'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-HostNetInterfaces.ps1'; Function = 'Get-HostNetInterfaces'}
        [pscustomobject]@{Key = '10'; Title = 'Hosts file'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-HostsFile.ps1'; Function = 'Get-HostsFile'; View = 'Raw'; DisplayProperty = 'Entry'}
        [pscustomobject]@{Key = '20'; Title = 'AbuseIPDB lookup'; Type = 'Script'; Section = 'Tools'; Status = 'Ready'; Path = 'Scripts/AbuseIPDB.ps1'; Function = 'Start-AbuseIPDBLookup'; Prompt = 'IpAddress'; NoLog = $true}
    )
}