function Get-HostsFile {
    [CmdletBinding()]
    param([string]$Path = (Join-Path $env:windir 'System32\drivers\etc\hosts'))

    $Lines = @(Get-Content -LiteralPath $Path -ErrorAction Stop)
    $LineNumber = 0
    $Found = $false
    foreach ($Line in $Lines) {
        $LineNumber++
        $Entry = ($Line -replace '#.*$', '').Trim()
        if (-not $Entry) {continue}
        $Found = $true
        $Parts = @($Entry -split '\s+')
        [pscustomobject]@{
            Entry = $Entry
            IPAddress = $Parts[0]
            Hostnames = ($Parts | Select-Object -Skip 1) -join ' '
            LineNumber = $LineNumber
        }
    }
    if (-not $Found) {Write-Host 'No active hosts file entries found.' -ForegroundColor Yellow}
}