function Start-ProcessExplorer {
    [CmdletBinding()]
    param()

    $Url = 'https://download.sysinternals.com/files/ProcessExplorer.zip'
    $ToolDirectory = Join-Path $env:TEMP ("BlueHwk-ProcessExplorer-{0}" -f [Guid]::NewGuid())
    $ArchivePath = Join-Path -Path $ToolDirectory -ChildPath (Split-Path $Url -Leaf)
    $DesktopDirectory = [Environment]::GetFolderPath('Desktop')
    if (-not $DesktopDirectory -or -not (Test-Path -LiteralPath $DesktopDirectory -PathType Container)) {throw 'The Desktop folder is unavailable.'}

    try {
        New-Item -Path $ToolDirectory -ItemType Directory -ErrorAction Stop | Out-Null
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Write-Host 'Downloading Process Explorer from Microsoft Sysinternals...' -ForegroundColor Cyan
        $WebClient = New-Object Net.WebClient
        try {$WebClient.DownloadFile($Url, $ArchivePath)}
        finally {$WebClient.Dispose()}

        $Architecture = if ($env:PROCESSOR_ARCHITEW6432) {$env:PROCESSOR_ARCHITEW6432} else {$env:PROCESSOR_ARCHITECTURE}
        $ExecutableName = switch ($Architecture) {
            'ARM64' {'procexp64a.exe'}
            'AMD64' {'procexp64.exe'}
            default {'procexp.exe'}
        }
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
        $TemporaryExecutable = Join-Path $ToolDirectory $ExecutableName
        $Archive = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
        try {
            $Entry = $Archive.GetEntry($ExecutableName)
            if (-not $Entry) {throw "The archive did not contain $ExecutableName."}
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($Entry, $TemporaryExecutable)
        }
        finally {$Archive.Dispose()}

        $Signature = Get-AuthenticodeSignature -LiteralPath $TemporaryExecutable -ErrorAction Stop
        if ($Signature.Status -ne 'Valid' -or -not $Signature.SignerCertificate -or $Signature.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
            throw 'The Process Explorer executable does not have a valid Microsoft signature.'
        }

        $ExecutablePath = Join-Path $DesktopDirectory $ExecutableName
        if (Test-Path -LiteralPath $ExecutablePath) {
            $ExecutablePath = Join-Path $DesktopDirectory ('{0}-BlueHwk-{1}.exe' -f [IO.Path]::GetFileNameWithoutExtension($ExecutableName), [Guid]::NewGuid())
        }
        [IO.File]::Move($TemporaryExecutable, $ExecutablePath)
        Start-Process -FilePath $ExecutablePath -WorkingDirectory $DesktopDirectory -ErrorAction Stop | Out-Null
        Write-Host "Process Explorer started from '$ExecutablePath'. VirusTotal checks remain controlled in Process Explorer." -ForegroundColor Green
    }
    finally {
        if (Test-Path -LiteralPath $ToolDirectory -PathType Container) {
            Remove-Item -LiteralPath $ToolDirectory -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}