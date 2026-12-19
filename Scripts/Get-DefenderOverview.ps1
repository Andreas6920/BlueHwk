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
        foreach ($Type in 'Path', 'Process', 'Extension', 'IpAddress') {
            foreach ($Value in $Preferences."Exclusion$Type") {
                if (-not [string]::IsNullOrWhiteSpace($Value)) {
                    [pscustomobject]@{Type = $Type; Value = $Value}
                }
            }
        }
    }
    catch {
        [pscustomobject]@{Type = 'Unavailable'; Value = $_.Exception.Message}
    }

    [pscustomobject]@{Status = @($Status); Exclusions = @($Exclusions | Where-Object {$_})}
}