function Start-Autoruns {
    [CmdletBinding()]
    param()

    $Architecture = if ($env:PROCESSOR_ARCHITEW6432) {$env:PROCESSOR_ARCHITEW6432} else {$env:PROCESSOR_ARCHITECTURE}
    $Executable = switch ($Architecture) {
        'ARM64' {'Autoruns64a.exe'}
        'AMD64' {'Autoruns64.exe'}
        default {'Autoruns.exe'}
    }
    $Desktop = [Environment]::GetFolderPath('Desktop')
    if (-not $Desktop -or -not (Test-Path -LiteralPath $Desktop -PathType Container)) {throw 'The Desktop folder is unavailable.'}

    $Destination = Join-Path $Desktop $Executable
    $TemporaryFile = Join-Path $env:TEMP ("BlueHwk-Autoruns-{0}.exe" -f [Guid]::NewGuid())
    try {
        Write-Host 'Downloading Autoruns from Microsoft Sysinternals...' -ForegroundColor Cyan
        $Client = New-Object Net.WebClient
        try {$Client.DownloadFile("https://live.sysinternals.com/$Executable", $TemporaryFile)}
        finally {$Client.Dispose()}

        $Signature = Get-AuthenticodeSignature -LiteralPath $TemporaryFile -ErrorAction Stop
        if ($Signature.Status -ne 'Valid' -or $Signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
            throw 'Autoruns does not have a valid Microsoft signature.'
        }

        if (Test-Path -LiteralPath $Destination) {
            $Destination = Join-Path $Desktop ("BlueHwk-{0}-{1}" -f [Guid]::NewGuid(), $Executable)
        }
        [IO.File]::Move($TemporaryFile, $Destination)
        Start-Process -FilePath $Destination -WorkingDirectory $Desktop -ErrorAction Stop | Out-Null
        Write-Host "Autoruns started from '$Destination'." -ForegroundColor Green
    }
    finally {
        if (Test-Path -LiteralPath $TemporaryFile) {Remove-Item -LiteralPath $TemporaryFile -Force -ErrorAction SilentlyContinue}
    }
}