function Get-DefenderOverview {
    [CmdletBinding()]
    param()

    $Status = try {
        Get-MpComputerStatus -ErrorAction Stop | Select-Object AMRunningMode, AMServiceEnabled,
            AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected,
            AntivirusSignatureVersion, AntivirusSignatureLastUpdated, QuickScanEndTime, FullScanEndTime
    }
    catch {
        [pscustomobject]@{Status = 'Unavailable'; Reason = $_.Exception.Message}
    }

    $Exclusions = try {
        $Preferences = Get-MpPreference -ErrorAction Stop
        $Placeholder = $null
        foreach ($Type in 'Path', 'Process', 'Extension', 'IpAddress') {
            foreach ($Value in $Preferences."Exclusion$Type") {
                if ($Value -like 'N/A:*') {$Placeholder = $Value; continue}
                if (-not [string]::IsNullOrWhiteSpace($Value)) {
                    [pscustomobject]@{Type = $Type; Value = $Value; Source = 'Defender'}
                }
            }
        }
        if ($Placeholder) {[pscustomobject]@{Type = 'Unavailable'; Value = $Placeholder; Source = 'Defender'}}
    }
    catch {
        # Get-MpPreference needs a running Defender service (e.g. not in Windows Sandbox).
        Write-Warning "Defender preferences are unavailable ($($_.Exception.Message)). Reading exclusions from the registry instead."
        $Roots = [ordered]@{
            Local = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions'
            Policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
        }
        $Types = [ordered]@{Paths = 'Path'; Processes = 'Process'; Extensions = 'Extension'; IpAddresses = 'IpAddress'}
        foreach ($Root in $Roots.GetEnumerator()) {
            foreach ($Type in $Types.GetEnumerator()) {
                $Key = Join-Path $Root.Value $Type.Key
                if (-not (Test-Path -LiteralPath $Key)) {continue}
                try {
                    foreach ($ValueName in (Get-Item -LiteralPath $Key -ErrorAction Stop).GetValueNames()) {
                        if ($ValueName) {[pscustomobject]@{Type = $Type.Value; Value = $ValueName; Source = "Registry ($($Root.Key))"}}
                    }
                }
                catch {
                    [pscustomobject]@{Type = 'Unavailable'; Value = "Could not read '$Key': $($_.Exception.Message)"; Source = "Registry ($($Root.Key))"}
                }
            }
        }
    }

    [pscustomobject]@{Status = @($Status); Exclusions = @($Exclusions | Where-Object {$_})}
}