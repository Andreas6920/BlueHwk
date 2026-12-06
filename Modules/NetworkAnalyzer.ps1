# NETWORK ANALYZER MODULE

# This module groups related network tools in a submenu so each script can also be reused by another module.
# The AbuseIPDB lookup is available directly here and is also used by the copied TCP connection analyzer.
[pscustomobject]@{
    Title = 'Network Analyzer'
    Mode = 'Menu'
    LogFolder = 'Network'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Network interfaces'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-HostNetInterfaces.ps1'; Function = 'Get-HostNetInterfaces'}
        [pscustomobject]@{Key = '2'; Title = 'Established TCP connections'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-NetStatInfo.ps1'; Function = 'Get-NetStatInfo'}
        [pscustomobject]@{Key = '3'; Title = 'AbuseIPDB IP lookup'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-AbuseIPDBLookup.ps1'; Function = 'Start-AbuseIPDBLookup'; Prompt = 'IpAddress'}
    )
}