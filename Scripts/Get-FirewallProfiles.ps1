function Get-FirewallProfiles {
    [CmdletBinding()]
    param()

    Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop
}