function Resolve-BlueHwkNetworkAddress {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$IPAddress)

    $Values = [System.Collections.Generic.List[string]]::new()
    foreach ($InputValue in $IPAddress) {
        $InputValue = $InputValue.Trim().Trim([char[]]@('"', "'"))
        if (Test-Path -LiteralPath $InputValue -PathType Leaf -ErrorAction SilentlyContinue) {
            if ([IO.Path]::GetExtension($InputValue) -ieq '.csv') {
                Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction Stop
                $Parser = [Microsoft.VisualBasic.FileIO.TextFieldParser]::new($InputValue)
                try {
                    $Parser.TextFieldType = [Microsoft.VisualBasic.FileIO.FieldType]::Delimited
                    $Parser.SetDelimiters(',')
                    $FirstRecord = $true
                    while (-not $Parser.EndOfData) {
                        $Fields = @($Parser.ReadFields())
                        if ($FirstRecord -and $Fields.Count -eq 1 -and $Fields[0] -match '^(?i:IP|IPAddress)$') {
                            $FirstRecord = $false
                            continue
                        }
                        $FirstRecord = $false
                        foreach ($Field in $Fields) {$Values.Add([string]$Field)}
                    }
                }
                finally {$Parser.Dispose()}
            }
            else {$Values.Add([string](Get-Content -LiteralPath $InputValue -Raw -ErrorAction Stop))}
        }
        elseif ($InputValue -match '(?i)\.(csv|txt)$') {throw "Address file not found: $InputValue"}
        else {$Values.Add($InputValue)}
    }

    $Addresses = [System.Collections.Generic.List[string]]::new()
    $Seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($Value in $Values) {
        foreach ($Candidate in ($Value -split '[,\r\n]+')) {
            $Candidate = $Candidate.Trim().Trim([char[]]@('"', "'"))
            if (-not $Candidate) {continue}
            $Parsed = $null
            if ($Candidate -notmatch ':' -and $Candidate -notmatch '^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$') {throw "Invalid IP address: $Candidate"}
            if (-not [Net.IPAddress]::TryParse($Candidate, [ref]$Parsed)) {throw "Invalid IP address: $Candidate"}
            if ($Parsed.Equals([Net.IPAddress]::Any) -or $Parsed.Equals([Net.IPAddress]::IPv6Any)) {throw "Unspecified IP address is not allowed: $Candidate"}
            $Normalized = $Parsed.ToString()
            if ($Seen.Add($Normalized)) {$Addresses.Add($Normalized)}
        }
    }
    if ($Addresses.Count -eq 0) {throw 'No IP addresses were provided.'}
    return $Addresses.ToArray()
}

function Get-BlueHwkNetworkRuleSpec {
    [CmdletBinding()]
    param([string[]]$Addresses, [switch]$All)

    $Targets = if ($All) {@('Internet')} else {$Addresses}
    foreach ($Target in $Targets) {
        $Identifier = 'Internet'
        if (-not $All) {
            $Hasher = [Security.Cryptography.SHA256]::Create()
            try {$Hash = $Hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($Target.ToLowerInvariant()))}
            finally {$Hasher.Dispose()}
            $Identifier = 'IP-' + ([BitConverter]::ToString($Hash).Replace('-', '').ToLowerInvariant())
        }
        foreach ($Direction in @('Inbound', 'Outbound')) {
            [pscustomobject]@{
                Name = "BlueHwk-NetworkResponse-$Identifier-$Direction"
                Target = $Target
                Direction = $Direction
            }
        }
    }
}

function Assert-BlueHwkFirewallAvailable {
    [CmdletBinding()]
    param()

    $NetworkProfiles = @(Get-NetConnectionProfile -ErrorAction Stop)
    if ($NetworkProfiles.Count -eq 0) {throw 'No active network profile was found; firewall enforcement cannot be verified.'}
    $FirewallProfiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    foreach ($NetworkProfile in $NetworkProfiles) {
        $ProfileName = if ([string]$NetworkProfile.NetworkCategory -eq 'DomainAuthenticated') {'Domain'} else {[string]$NetworkProfile.NetworkCategory}
        $FirewallProfile = $FirewallProfiles | Where-Object {$_.Name -eq $ProfileName} | Select-Object -First 1
        if (-not $FirewallProfile -or [string]$FirewallProfile.Enabled -ne 'True' -or [string]$FirewallProfile.AllowLocalFirewallRules -ne 'True') {
            throw "The active $ProfileName firewall profile is disabled or does not allow local firewall rules. Network blocking cannot be verified."
        }
    }
}

function Stop-NetworkConnection {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'IPAddress')][string[]]$IPAddress,
        [Parameter(Mandatory, ParameterSetName = 'All')][switch]$All
    )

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

function Start-NetworkConnection {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'IPAddress')][string[]]$IPAddress,
        [Parameter(Mandatory, ParameterSetName = 'All')][switch]$All
    )

    $Addresses = if ($All) {@()} else {@(Resolve-BlueHwkNetworkAddress -IPAddress $IPAddress)}
    $Specifications = @(Get-BlueHwkNetworkRuleSpec -Addresses $Addresses -All:$All)
    $TargetDescription = if ($All) {'Internet isolation rules'} else {$Addresses -join ', '}
    if (-not $PSCmdlet.ShouldProcess($TargetDescription, 'Remove BlueHwk network blocks')) {return}

    $ExistingRules = @{}
    foreach ($Rule in @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop)) {$ExistingRules[[string]$Rule.Name] = $Rule}
    $RulesToRemove = [System.Collections.Generic.List[string]]::new()
    foreach ($Specification in $Specifications) {
        $Rule = $ExistingRules[$Specification.Name]
        if (-not $Rule) {continue}
        if ($Rule.Group -ne 'BlueHwk Network Response') {throw "Firewall rule '$($Specification.Name)' is not owned by BlueHwk and was not removed."}
        $RulesToRemove.Add($Specification.Name)
    }
    foreach ($Name in $RulesToRemove) {Remove-NetFirewallRule -Name $Name -PolicyStore PersistentStore -ErrorAction Stop}
    foreach ($Target in $(if ($All) {@('Internet')} else {$Addresses})) {
        [pscustomobject]@{Action = 'Restore'; Target = $Target; Direction = 'Inbound and Outbound'; Status = 'BlueHwk rules removed'}
    }
}