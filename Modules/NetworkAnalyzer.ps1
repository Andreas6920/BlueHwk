# NETWORK ANALYZER MODULE

# This module groups related network tools in a submenu so each script can also be reused by another module.
# The AbuseIPDB lookup is available directly and automatically enriches connections when a key is available.
$ConnectionColumns = @('DestinationIP', 'DestinationPort', 'State', 'PID', 'ProcessName', 'Domain', 'ISP', 'Country', 'AbusedReports', 'ConfidenceScore', 'LastReportedAt', 'AbuseLookupErr')
$FirewallColumns = @('DisplayName', 'Direction', 'Action', 'Profile', 'Program', 'Indicators')
$ChangeColumns = @('TimeCreated', 'Action', 'RuleName', 'Profile', 'CurrentState')
$RouteColumns = @('InterfaceIndex', 'DestinationPrefix', 'NextHop', 'RouteMetric', 'InterfaceMetric')
[pscustomobject]@{
    Title = 'Network Analyzer'
    Mode = 'Menu'
    LogFolder = 'Network'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Network interfaces'; Type = 'Script'; Section = 'Investigate'; Status = 'Ready'; Path = 'Scripts/Get-HostNetInterfaces.ps1'; Function = 'Get-HostNetInterfaces'}
        [pscustomobject]@{Key = '2'; Title = 'Established TCP connections'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-NetStatInfo.ps1'; Function = 'Get-NetStatInfo'; Dependencies = @('Scripts/AbuseIPDB.ps1'); DisplayProperties = $ConnectionColumns; LogName = 'TCP_connections'; LogNameWhenProperty = @{Property = 'AbuseLookupStatus'; Name = 'TCP_connections_AbuseIPDB'}}
        [pscustomobject]@{Key = '3'; Title = 'DNS cache'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-DnsCache.ps1'; Function = 'Get-DnsCache'; View = 'List'}
        [pscustomobject]@{Key = '4'; Title = 'Firewall rules'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-FirewallRules.ps1'; Function = 'Get-FirewallRules'; DisplayProperties = $FirewallColumns}
        [pscustomobject]@{Key = '5'; Title = 'Firewall rules with indicators'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-FirewallRules.ps1'; Function = 'Get-FirewallRules'; Parameters = @{IndicatorsOnly = $true}; DisplayProperties = $FirewallColumns}
        [pscustomobject]@{Key = '6'; Title = 'Recent firewall rule changes'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-FirewallRuleChanges.ps1'; Function = 'Get-FirewallRuleChanges'; DisplayProperties = $ChangeColumns}
        [pscustomobject]@{Key = '7'; Title = 'Routing table'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-RoutingTable.ps1'; Function = 'Get-RoutingTable'; DisplayProperties = $RouteColumns}
        [pscustomobject]@{Key = '8'; Title = 'Hosts file'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-HostsFile.ps1'; Function = 'Get-HostsFile'; View = 'Raw'; DisplayProperty = 'Entry'}
        [pscustomobject]@{Key = '10'; Title = 'AbuseIPDB IP lookup'; Type = 'Script'; Section = 'Tools'; Status = 'Ready'; Path = 'Scripts/AbuseIPDB.ps1'; Function = 'Start-AbuseIPDBLookup'; Prompt = 'IpAddress'; NoLog = $true}
        [pscustomobject]@{Key = '11'; Title = 'Block an IP'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Stop-NetworkConnection.ps1'; Function = 'Stop-NetworkConnection'; Dependencies = @('Scripts/Start-NetworkConnection.ps1'); Prompt = 'NetworkIPAddress'; NoLog = $true}
        [pscustomobject]@{Key = '12'; Title = 'Unblock an IP'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-NetworkConnection.ps1'; Function = 'Start-NetworkConnection'; Prompt = 'NetworkIPAddress'; NoLog = $true}
        [pscustomobject]@{Key = '13'; Title = 'Isolate This PC From the Internet'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Stop-NetworkConnection.ps1'; Function = 'Stop-NetworkConnection'; Dependencies = @('Scripts/Start-NetworkConnection.ps1'); Parameters = @{All = $true}; NoLog = $true}
        [pscustomobject]@{Key = '14'; Title = 'Restore Internet access'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-NetworkConnection.ps1'; Function = 'Start-NetworkConnection'; Parameters = @{All = $true}; NoLog = $true}
    )
}