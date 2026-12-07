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