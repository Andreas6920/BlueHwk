function Get-FirewallRules {
    [CmdletBinding()]
    param()

    # Read every filter once and match by InstanceID; per-rule filter queries are very slow.
    $Rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -ErrorAction Stop)
    $Filters = @{}
    foreach ($Command in 'Get-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter', 'Get-NetFirewallApplicationFilter') {
        $Index = @{}
        try {
            foreach ($Filter in @(& $Command -PolicyStore ActiveStore -ErrorAction Stop)) {$Index[[string]$Filter.InstanceID] = $Filter}
        }
        catch {Write-Warning "$Command failed ($($_.Exception.Message)); related columns are empty. Run BlueHwk as administrator."}
        $Filters[$Command] = $Index
    }

    $Results = foreach ($Rule in $Rules) {
        $Id = [string]$Rule.InstanceID
        $Port = $Filters['Get-NetFirewallPortFilter'][$Id]
        $Address = $Filters['Get-NetFirewallAddressFilter'][$Id]
        $Application = $Filters['Get-NetFirewallApplicationFilter'][$Id]
        [pscustomobject]@{
            DisplayName = $Rule.DisplayName
            Direction = [string]$Rule.Direction
            Action = [string]$Rule.Action
            Profile = [string]$Rule.Profile
            Protocol = $Port.Protocol
            LocalPort = @($Port.LocalPort) -join ', '
            RemotePort = @($Port.RemotePort) -join ', '
            RemoteAddress = @($Address.RemoteAddress) -join ', '
            Program = $Application.Program
            Group = $Rule.DisplayGroup
            Source = [string]$Rule.PolicyStoreSourceType
            Name = $Rule.Name
        }
    }

    $Results | Sort-Object Direction, Action, DisplayName
}
