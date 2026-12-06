function Start-ProcessExplorer {
    [CmdletBinding()]
    param()

    $ToolDirectory = Join-Path $env:TEMP ("BlueHwk-ProcessExplorer-{0}" -f [Guid]::NewGuid())
    $ArchivePath = Join-Path $ToolDirectory 'ProcessExplorer.zip'
    $Started = $false
    try {
        New-Item -Path $ToolDirectory -ItemType Directory -ErrorAction Stop | Out-Null
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Write-Host 'Downloading Process Explorer from Microsoft Sysinternals...' -ForegroundColor Cyan
        Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/ProcessExplorer.zip' -OutFile $ArchivePath -UseBasicParsing -ErrorAction Stop
        Expand-Archive -LiteralPath $ArchivePath -DestinationPath $ToolDirectory -Force -ErrorAction Stop

        $Architecture = if ($env:PROCESSOR_ARCHITEW6432) {$env:PROCESSOR_ARCHITEW6432} else {$env:PROCESSOR_ARCHITECTURE}
        $ExecutableName = switch ($Architecture) {
            'ARM64' {'procexp64a.exe'}
            'AMD64' {'procexp64.exe'}
            default {'procexp.exe'}
        }
        $ExecutablePath = Join-Path $ToolDirectory $ExecutableName
        if (-not (Test-Path -LiteralPath $ExecutablePath -PathType Leaf)) {throw "The archive did not contain $ExecutableName."}
        $Signature = Get-AuthenticodeSignature -LiteralPath $ExecutablePath -ErrorAction Stop
        if ($Signature.Status -ne 'Valid' -or -not $Signature.SignerCertificate -or $Signature.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
            throw 'The Process Explorer executable does not have a valid Microsoft signature.'
        }

        Start-Process -FilePath $ExecutablePath -WorkingDirectory $ToolDirectory -ErrorAction Stop | Out-Null
        $Started = $true
        Write-Host "Process Explorer started from '$ToolDirectory'. VirusTotal checks remain controlled in Process Explorer." -ForegroundColor Green
    }
    finally {
        if (-not $Started -and (Test-Path -LiteralPath $ToolDirectory -PathType Container)) {
            Remove-Item -LiteralPath $ToolDirectory -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}