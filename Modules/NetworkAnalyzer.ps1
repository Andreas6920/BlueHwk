# NETWORK ANALYZER MODULE

# This module groups related network tools in a submenu so each script can also be reused by another module.
# The AbuseIPDB lookup is available directly and through an explicitly selected connection analysis.
$ConnectionColumns = @('DestinationIP', 'DestinationPort', 'State', 'PID', 'ProcessName', 'Domain', 'ISP', 'Country', 'AbusedReports', 'ConfidenceScore', 'LastReportedAt', 'AbuseLookupErr')
[pscustomobject]@{
    Title = 'Network Analyzer'
    Mode = 'Menu'
    LogFolder = 'Network'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Network interfaces'; Type = 'Script'; Section = 'Investigate'; Status = 'Ready'; Path = 'Scripts/Get-HostNetInterfaces.ps1'; Function = 'Get-HostNetInterfaces'}
        [pscustomobject]@{Key = '2'; Title = 'Established TCP connections'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-NetStatInfo.ps1'; Function = 'Get-NetStatInfo'; Parameters = @{SkipAbuseIPDBLookup = $true}; DisplayProperties = $ConnectionColumns}
        [pscustomobject]@{Key = '3'; Title = 'Established TCP connections with AbuseIPDB'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-NetStatInfo.ps1'; Function = 'Get-NetStatInfo'; Dependencies = @('Scripts/Start-AbuseIPDBLookup.ps1'); DisplayProperties = $ConnectionColumns}
        [pscustomobject]@{Key = '4'; Title = 'DNS cache'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-BlueHwkDnsCache.ps1'; Function = 'Get-BlueHwkDnsCache'; View = 'List'}
        [pscustomobject]@{Key = '5'; Title = 'Listening TCP ports and UDP endpoints'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-BlueHwkListeningPorts.ps1'; Function = 'Get-BlueHwkListeningPorts'; View = 'List'}
        [pscustomobject]@{Key = '10'; Title = 'AbuseIPDB IP lookup'; Type = 'Script'; Section = 'Tools'; Status = 'Ready'; Path = 'Scripts/Start-AbuseIPDBLookup.ps1'; Function = 'Start-AbuseIPDBLookup'; Prompt = 'IpAddress'}
        [pscustomobject]@{Key = '11'; Title = 'Block an IP'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-NetworkResponse.ps1'; Function = 'Stop-NetworkConnection'; Prompt = 'NetworkIPAddress'}
        [pscustomobject]@{Key = '12'; Title = 'Unblock an IP'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-NetworkResponse.ps1'; Function = 'Start-NetworkConnection'; Prompt = 'NetworkIPAddress'}
        [pscustomobject]@{Key = '13'; Title = 'Isolate This PC From the Internet'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-NetworkResponse.ps1'; Function = 'Stop-NetworkConnection'; Parameters = @{All = $true}}
        [pscustomobject]@{Key = '14'; Title = 'Restore Internet access'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-NetworkResponse.ps1'; Function = 'Start-NetworkConnection'; Parameters = @{All = $true}}
    )
}