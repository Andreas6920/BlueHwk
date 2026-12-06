# NETWORK ANALYZER MODULE

# This module groups related network tools in a submenu so each script can also be reused by another module.
# The AbuseIPDB lookup is available directly and through an explicitly selected connection analysis.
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
        [pscustomobject]@{Key = '2'; Title = 'Established TCP connections'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-NetStatInfo.ps1'; Function = 'Get-NetStatInfo'; Parameters = @{SkipAbuseIPDBLookup = $true}; DisplayProperties = $ConnectionColumns; LogName = 'TCP_connections'}
        [pscustomobject]@{Key = '3'; Title = 'Established TCP connections with AbuseIPDB'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-NetStatInfo.ps1'; Function = 'Get-NetStatInfo'; Dependencies = @('Scripts/Start-AbuseIPDBLookup.ps1'); DisplayProperties = $ConnectionColumns; LogName = 'TCP_connections_AbuseIPDB'}
        [pscustomobject]@{Key = '4'; Title = 'DNS cache'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-DnsCache.ps1'; Function = 'Get-DnsCache'; View = 'List'}
        [pscustomobject]@{Key = '5'; Title = 'Firewall rules'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-FirewallRules.ps1'; Function = 'Get-FirewallRules'; DisplayProperties = $FirewallColumns}
        [pscustomobject]@{Key = '6'; Title = 'Firewall rules with indicators'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-FirewallRules.ps1'; Function = 'Get-FirewallRules'; Parameters = @{IndicatorsOnly = $true}; DisplayProperties = $FirewallColumns}
        [pscustomobject]@{Key = '7'; Title = 'Recent firewall rule changes'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-FirewallRuleChanges.ps1'; Function = 'Get-FirewallRuleChanges'; DisplayProperties = $ChangeColumns}
        [pscustomobject]@{Key = '8'; Title = 'Routing table'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-RoutingTable.ps1'; Function = 'Get-RoutingTable'; DisplayProperties = $RouteColumns}
        [pscustomobject]@{Key = '9'; Title = 'Hosts file'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-HostsFile.ps1'; Function = 'Get-HostsFile'; View = 'Raw'; DisplayProperty = 'Entry'}
        [pscustomobject]@{Key = '10'; Title = 'AbuseIPDB IP lookup'; Type = 'Script'; Section = 'Tools'; Status = 'Ready'; Path = 'Scripts/Start-AbuseIPDBLookup.ps1'; Function = 'Start-AbuseIPDBLookup'; Prompt = 'IpAddress'; NoLog = $true}
        [pscustomobject]@{Key = '11'; Title = 'Block an IP'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-NetworkResponse.ps1'; Function = 'Stop-NetworkConnection'; Prompt = 'NetworkIPAddress'; NoLog = $true}
        [pscustomobject]@{Key = '12'; Title = 'Unblock an IP'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-NetworkResponse.ps1'; Function = 'Start-NetworkConnection'; Prompt = 'NetworkIPAddress'; NoLog = $true}
        [pscustomobject]@{Key = '13'; Title = 'Isolate This PC From the Internet'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-NetworkResponse.ps1'; Function = 'Stop-NetworkConnection'; Parameters = @{All = $true}; NoLog = $true}
        [pscustomobject]@{Key = '14'; Title = 'Restore Internet access'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-NetworkResponse.ps1'; Function = 'Start-NetworkConnection'; Parameters = @{All = $true}; NoLog = $true}
    )
}