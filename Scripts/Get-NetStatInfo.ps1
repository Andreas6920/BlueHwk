function Get-NetStatInfo {
    <#
    .SYNOPSIS
        Lists established TCP connections and optionally enriches public remote IPs with AbuseIPDB data.

    .DESCRIPTION
        Returns structured objects suitable for CSV export. Load AbuseIPDB.ps1 for automatic key resolution and enrichment.

    .PARAMETER MaxAgeInDays
        How far back AbuseIPDB should look.

    .PARAMETER TimeoutSec
        Request timeout in seconds.

    .PARAMETER SkipAbuseIPDBLookup
        Skip enrichment calls to AbuseIPDB.

    .PARAMETER ApiKey
        Optional AbuseIPDB API key. When omitted, the shared resolver checks the existing key sources without prompting.

    .EXAMPLE
        Get-NetStatInfo -SkipAbuseIPDBLookup | Export-Csv -Path C:\net.csv -NoTypeInformation -Encoding UTF8 -Force
    #>

    [CmdletBinding()]
    param(
        [int]$MaxAgeInDays = 90,
        [int]$TimeoutSec = 10,
        [switch]$SkipAbuseIPDBLookup,
        [string]$ApiKey
    )







        function Get-AddressScope {
            param([string]$Address)

            $Parsed = $null
            if (-not [Net.IPAddress]::TryParse($Address, [ref]$Parsed)) {return 'Unknown'}
            if ($Parsed.IsIPv4MappedToIPv6) {$Parsed = $Parsed.MapToIPv4()}
            if ([Net.IPAddress]::IsLoopback($Parsed)) {return 'Loopback'}
            $Bytes = $Parsed.GetAddressBytes()

            if ($Parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) {
                if ($Bytes[0] -eq 10 -or ($Bytes[0] -eq 172 -and $Bytes[1] -ge 16 -and $Bytes[1] -le 31) -or ($Bytes[0] -eq 192 -and $Bytes[1] -eq 168)) {return 'Private'}
                if ($Bytes[0] -eq 0 -or $Bytes[0] -ge 224 -or ($Bytes[0] -eq 100 -and $Bytes[1] -ge 64 -and $Bytes[1] -le 127) -or ($Bytes[0] -eq 169 -and $Bytes[1] -eq 254) -or ($Bytes[0] -eq 192 -and $Bytes[1] -eq 0 -and $Bytes[2] -in @(0, 2)) -or ($Bytes[0] -eq 192 -and $Bytes[1] -eq 88 -and $Bytes[2] -eq 99) -or ($Bytes[0] -eq 198 -and $Bytes[1] -in @(18, 19)) -or ($Bytes[0] -eq 198 -and $Bytes[1] -eq 51 -and $Bytes[2] -eq 100) -or ($Bytes[0] -eq 203 -and $Bytes[1] -eq 0 -and $Bytes[2] -eq 113)) {return 'Special'}
                return 'Public'
            }

            if (($Bytes[0] -band 0xFE) -eq 0xFC) {return 'Private'}
            if (($Bytes[0] -band 0xE0) -ne 0x20 -or ($Bytes[0] -eq 0x20 -and $Bytes[1] -eq 0x01 -and (($Bytes[2] -band 0xFE) -eq 0 -or ($Bytes[2] -eq 0x0D -and $Bytes[3] -eq 0xB8))) -or ($Bytes[0] -eq 0x20 -and $Bytes[1] -eq 0x02) -or ($Bytes[0] -eq 0x3F -and $Bytes[1] -eq 0xFF -and ($Bytes[2] -band 0xF0) -eq 0)) {return 'Special'}
            return 'Public'
        }

    # Collect connections
    $Connections = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object {$_.State -eq 'Established'})
    $Processes = @{}
    try {
        foreach ($Process in @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) {
            $Processes[[int]$Process.ProcessId] = $Process
        }
    }
    catch {Write-Warning "Process details are unavailable: $($_.Exception.Message)"}

    # AbuseIPDB cache (per unique IP)
    $AbuseCache = @{}
    $UseAbuseIPDB = $false
    $ResolvedApiKey = $null
    if (-not $SkipAbuseIPDBLookup) {
        if (Get-Command Get-AbuseIPDBApiKey -CommandType Function -ErrorAction SilentlyContinue) {$ResolvedApiKey = Get-AbuseIPDBApiKey -ApiKey $ApiKey}
        elseif ($ApiKey) {$ResolvedApiKey = $ApiKey}
        else {$ResolvedApiKey = $env:ABUSEIPDB}

        if ([string]::IsNullOrWhiteSpace($ResolvedApiKey)) {Write-Host '[!]    AbuseIPDB ApiKey not provided' -ForegroundColor Red}
        elseif (-not (Get-Command Start-AbuseIPDBLookup -CommandType Function -ErrorAction SilentlyContinue)) {Write-Warning 'AbuseIPDB lookup is unavailable; showing local results only.'}
        else {$UseAbuseIPDB = $true}
    }

    $Results = foreach ($Connection in $Connections) {
        $RemoteIP = [string]$Connection.RemoteAddress
        $AddressScope = Get-AddressScope -Address $RemoteIP
        $Process = $Processes[[int]$Connection.OwningProcess]
        $ProcessName = if ($Process) {[IO.Path]::GetFileNameWithoutExtension([string]$Process.Name)} else {$null}
        if (-not $ProcessName) {
            $FallbackProcess = Get-Process -Id $Connection.OwningProcess -ErrorAction SilentlyContinue
            if ($FallbackProcess) {$ProcessName = $FallbackProcess.ProcessName}
        }

        $Abuse = $null
        $LookupStatus = if ($AddressScope -ne 'Public') {'SkippedNonPublic'} else {'Pending'}
        if ($UseAbuseIPDB -and $LookupStatus -eq 'Pending') {
            if (-not $AbuseCache.ContainsKey($RemoteIP)) {
                try {
                    $LookupResult = Start-AbuseIPDBLookup -IpAddress $RemoteIP -MaxAgeInDays $MaxAgeInDays -TimeoutSec $TimeoutSec -ApiKey $ResolvedApiKey -ErrorAction Stop
                    if (-not $LookupResult) {throw 'The lookup returned no result.'}
                    $AbuseCache[$RemoteIP] = $LookupResult
                }
                catch {$AbuseCache[$RemoteIP] = [pscustomobject]@{Error = $_.Exception.Message}}
            }
            $Abuse = $AbuseCache[$RemoteIP]
            $LookupStatus = if ($Abuse.Error) {'Failed'} else {'Complete'}
        }

        $Record = [ordered]@{
            LocalAddress = $Connection.LocalAddress
            LocalPort = $Connection.LocalPort
            DestinationIP = $RemoteIP
            DestinationPort = $Connection.RemotePort
            AddressScope = $AddressScope
            State = $Connection.State
            PID = $Connection.OwningProcess
            ProcessName = $ProcessName
            FilePath = if ($Process) {$Process.ExecutablePath} else {$null}
            CommandLine = if ($Process) {$Process.CommandLine} else {$null}
        }
        if ($UseAbuseIPDB) {
            $Record['Domain'] = $Abuse.Domain
            $Record['ISP'] = $Abuse.ISP
            $Record['Country'] = $Abuse.Country
            $Record['AbusedReports'] = $Abuse.TotalReports
            $Record['ConfidenceScore'] = $Abuse.AbuseScore
            $Record['LastReportedAt'] = $Abuse.LastReportedAt
            $Record['AbuseLookupStatus'] = $LookupStatus
            $Record['AbuseLookupErr'] = $Abuse.Error
        }
        [pscustomobject]$Record
    }

    if ($UseAbuseIPDB) {$Results | Sort-Object ISP, Domain, DestinationIP, DestinationPort}
    else {$Results | Sort-Object DestinationIP, DestinationPort}
}
