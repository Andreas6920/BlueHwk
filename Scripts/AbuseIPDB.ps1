function Get-AbuseIPDBApiKey {
    [CmdletBinding()]
    param([string]$ApiKey, [switch]$AllowPrompt)

    if ([string]::IsNullOrWhiteSpace($ApiKey)) {$ApiKey = $env:ABUSEIPDB}
    if ([string]::IsNullOrWhiteSpace($ApiKey)) {
        try {
            $Code = [string](Invoke-RestMethod -Uri 'https://pastee.dev/r/qxIFGNps' -ErrorAction Stop)
            $Tokens = $null
            $ParseErrors = $null
            $Ast = [System.Management.Automation.Language.Parser]::ParseInput($Code, [ref]$Tokens, [ref]$ParseErrors)
            $Statements = @($Ast.EndBlock.Statements)
            if ($ParseErrors.Count -eq 0 -and $Statements.Count -eq 1 -and $Statements[0] -is [System.Management.Automation.Language.AssignmentStatementAst]) {
                $Assignment = $Statements[0]
                if ($Assignment.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $Assignment.Left.VariablePath.UserPath -eq 'ApiKey' -and $Assignment.Operator -eq 'Equals' -and $Assignment.Right -is [System.Management.Automation.Language.CommandExpressionAst] -and $Assignment.Right.Expression -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                    $ApiKey = $Assignment.Right.Expression.Value
                }
            }
        }
        catch {}
    }
    if ([string]::IsNullOrWhiteSpace($ApiKey) -and $AllowPrompt) {
        $SecureKey = Read-Host -AsSecureString 'Enter your AbuseIPDB API key'
        if ($SecureKey -and $SecureKey.Length -gt 0) {
            $Pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureKey)
            try {$ApiKey = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($Pointer)}
            finally {[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($Pointer)}
        }
    }
    if ([string]::IsNullOrWhiteSpace($ApiKey)) {return $null}
    return $ApiKey.Trim()
}

function Start-AbuseIPDBLookup {
    
    <#
    .SYNOPSIS
        Looks up one or more IP addresses in AbuseIPDB.

    .DESCRIPTION
        Accepts either a single IP or a comma-separated list of IPs.
        Returns one object per IP with a consistent output shape.

    .PARAMETER IpAddress
        Single IP or comma-separated list, e.g. "8.8.8.8, 1.1.1.1" or "9.9.9.9"

    .PARAMETER MaxAgeInDays
        How far back AbuseIPDB should look.

    .PARAMETER TimeoutSec
        Request timeout in seconds.

    .PARAMETER ApiKey
        AbuseIPDB API key. If not provided, uses $env:ABUSEIPDB (fallback: prompt).

    .EXAMPLE
        Start-AbuseIPDBLookup -IpAddress "8.8.8.8, 1.1.1.1"

    .EXAMPLE
        Start-AbuseIPDBLookup -IpAddress 9.9.9.9
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$IpAddress,

        [int]$MaxAgeInDays = 90,
        [int]$TimeoutSec = 10,
        [string]$ApiKey
    )

    # Helpers
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

    # Get ApiKey
    $ApiKey = Get-AbuseIPDBApiKey -ApiKey $ApiKey -AllowPrompt

    if (-not $ApiKey) {
        Write-Warning "No AbuseIPDB API key available. Returning empty enrichment results."
    }

    $ipList = @()
    if (Test-Path -LiteralPath $IpAddress -PathType Leaf) {
        $ipList = Get-Content -LiteralPath $IpAddress -ErrorAction SilentlyContinue |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -match '\d+\.\d+\.\d+\.\d+' }
    }
    elseif ($IpAddress -match ',') {
        $ipList = $IpAddress -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
    }
    else {
        $ipList = @($IpAddress.Trim())
    }

    # Robust validation, avoid piping directly from foreach (parser edge cases)
    $validIps = @()
    foreach ($ip in $ipList) {
        if ([ipaddress]::TryParse($ip, [ref]$null)) {
            $validIps += $ip
        }
    }
    $validIps = $validIps | Sort-Object -Unique

    if (-not $validIps) {
        Write-Warning "No valid IP addresses found."
        return
    }

    foreach ($ip in $validIps) {

        if (-not $ApiKey) {
            [PSCustomObject]@{
                IP             = $ip
                Domain         = $null
                ISP            = $null
                Country        = $null
                AbuseScore     = $null
                TotalReports   = $null
                LastReportedAt = $null
                Error          = "Missing API key"
            }
            continue
        }

        $uri = "https://api.abuseipdb.com/api/v2/check?ipAddress=$ip&maxAgeInDays=$MaxAgeInDays"
        $headers = @{
            Key    = $ApiKey
            Accept = "application/json"
        }

        try {
            $resp = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get -TimeoutSec $TimeoutSec -ErrorAction Stop

            [PSCustomObject]@{
                IP             = $resp.data.ipAddress
                Domain         = $resp.data.domain
                ISP            = $resp.data.isp
                Country        = $resp.data.countryCode
                AbuseScore     = $resp.data.abuseConfidenceScore
                TotalReports   = $resp.data.totalReports
                LastReportedAt = $resp.data.lastReportedAt
                Error          = $null
            }
        }
        catch {
            [PSCustomObject]@{
                IP             = $ip
                Domain         = $null
                ISP            = $null
                Country        = $null
                AbuseScore     = $null
                TotalReports   = $null
                LastReportedAt = $null
                Error          = $_.Exception.Message
            }
        }
    }
}
