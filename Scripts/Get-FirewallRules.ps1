function Get-FirewallRules {
    [CmdletBinding()]
    param([switch]$IndicatorsOnly)

    $Rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore -ErrorAction Stop)
    $IncompleteRules = 0
    foreach ($Rule in $Rules) {
        $Errors = [System.Collections.Generic.List[string]]::new()
        $Application = $null
        $Port = $null
        $Address = $null
        $Service = $null
        try {$Application = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop}
        catch {$Errors.Add("Application: $($_.Exception.Message)")}
        try {$Port = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop}
        catch {$Errors.Add("Port: $($_.Exception.Message)")}
        try {$Address = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop}
        catch {$Errors.Add("Address: $($_.Exception.Message)")}
        try {$Service = Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop}
        catch {$Errors.Add("Service: $($_.Exception.Message)")}
        if ($Errors.Count -gt 0) {$IncompleteRules++}

        $Indicators = [System.Collections.Generic.List[string]]::new()
        $Program = [string]$Application.Program
        if ([string]$Rule.Action -eq 'Allow' -and [string]$Rule.Enabled -eq 'True' -and $Program -and $Program -ne 'Any') {
            if ($Program -match '(?i)\\(Users|AppData|Temp|ProgramData|PerfLogs)\\') {$Indicators.Add('Allow rule targets a user or potentially writable location')}
            if ($Program -match '(?i)(?:^|\\)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$') {$Indicators.Add('Allow rule targets a Windows command or script utility')}
        }
        if ($IndicatorsOnly -and $Indicators.Count -eq 0) {continue}

        [pscustomobject]@{
            DisplayName = $Rule.DisplayName
            Name = $Rule.Name
            Enabled = $Rule.Enabled
            Direction = $Rule.Direction
            Action = $Rule.Action
            Profile = $Rule.Profile
            PolicyStoreSourceType = $Rule.PolicyStoreSourceType
            PolicyStoreSource = $Rule.PolicyStoreSource
            Program = $Program
            Service = $Service.Service
            Protocol = $Port.Protocol
            LocalPort = @($Port.LocalPort) -join ', '
            RemotePort = @($Port.RemotePort) -join ', '
            LocalAddress = @($Address.LocalAddress) -join ', '
            RemoteAddress = @($Address.RemoteAddress) -join ', '
            Indicators = $Indicators -join '; '
            InspectionErrors = $Errors -join '; '
        }
    }
    if ($IndicatorsOnly -and $IncompleteRules -gt 0) {Write-Warning "Some filter details were unavailable for $IncompleteRules rule(s); indicator results may be incomplete."}
}