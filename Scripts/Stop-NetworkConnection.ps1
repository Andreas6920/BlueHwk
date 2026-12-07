function Stop-NetworkConnection {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'IPAddress')][string[]]$IPAddress,
        [Parameter(Mandatory, ParameterSetName = 'All')][switch]$All
    )

    foreach ($Dependency in @('Resolve-BlueHwkNetworkAddress', 'Get-BlueHwkNetworkRuleSpec', 'Assert-BlueHwkFirewallAvailable')) {
        if (-not (Get-Command -Name $Dependency -CommandType Function -ErrorAction SilentlyContinue)) {throw 'Load Start-NetworkConnection.ps1 before using Stop-NetworkConnection.'}
    }
    $Addresses = if ($All) {@()} else {@(Resolve-BlueHwkNetworkAddress -IPAddress $IPAddress)}
    $Specifications = @(Get-BlueHwkNetworkRuleSpec -Addresses $Addresses -All:$All)
    $TargetDescription = if ($All) {'Internet addresses'} else {$Addresses -join ', '}
    if ($All) {Write-Warning 'This can interrupt remote access. The Internet firewall keyword may not cover traffic through local proxies or VPNs; verify isolation independently.'}
    if (-not $PSCmdlet.ShouldProcess($TargetDescription, 'Block inbound and outbound traffic')) {return}

    Assert-BlueHwkFirewallAvailable
    $ExistingRules = @{}
    foreach ($Rule in @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop)) {$ExistingRules[[string]$Rule.Name] = $Rule}
    $Created = [System.Collections.Generic.List[string]]::new()
    try {
        foreach ($Specification in $Specifications) {
            $Existing = $ExistingRules[$Specification.Name]
            if ($Existing) {
                $Filter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $Existing -ErrorAction Stop
                if ($Existing.Group -ne 'BlueHwk Network Response' -or [string]$Existing.Direction -ne $Specification.Direction -or [string]$Existing.Action -ne 'Block' -or [string]$Existing.Enabled -ne 'True' -or @($Filter.RemoteAddress).Count -ne 1 -or @($Filter.RemoteAddress)[0] -ine $Specification.Target) {
                    throw "Firewall rule '$($Specification.Name)' already exists with different settings."
                }
            }
            else {
                New-NetFirewallRule -Name $Specification.Name -DisplayName "BlueHwk block $($Specification.Target) $($Specification.Direction)" -Group 'BlueHwk Network Response' -Direction $Specification.Direction -Action Block -Enabled True -Profile Any -RemoteAddress $Specification.Target -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
                $Created.Add($Specification.Name)
            }
            $ActiveRule = Get-NetFirewallRule -Name $Specification.Name -PolicyStore ActiveStore -ErrorAction Stop
            if (-not $ActiveRule -or $ActiveRule.Group -ne 'BlueHwk Network Response' -or [string]$ActiveRule.Enabled -ne 'True' -or [string]$ActiveRule.Action -ne 'Block' -or [string]$ActiveRule.Direction -ne $Specification.Direction) {
                throw "Firewall rule '$($Specification.Name)' is not active with the expected settings."
            }
            $ActiveFilter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $ActiveRule -ErrorAction Stop
            if (@($ActiveFilter.RemoteAddress).Count -ne 1 -or @($ActiveFilter.RemoteAddress)[0] -ine $Specification.Target) {
                throw "Firewall rule '$($Specification.Name)' is active with an unexpected remote address."
            }
        }
    }
    catch {
        $Failure = $_.Exception.Message
        foreach ($Name in $Created) {
            try {Remove-NetFirewallRule -Name $Name -PolicyStore PersistentStore -ErrorAction Stop}
            catch {Write-Warning "Could not roll back firewall rule '$Name': $($_.Exception.Message)"}
        }
        throw "Could not apply network block: $Failure"
    }

    Write-Warning 'Firewall rules are present in active policy. Verify that traffic is actually blocked; policy, proxies, and existing connections can affect enforcement.'
    foreach ($Target in $(if ($All) {@('Internet')} else {$Addresses})) {
        [pscustomobject]@{Action = 'Block'; Target = $Target; Direction = 'Inbound and Outbound'; Status = 'Rules present in active policy'}
    }
}