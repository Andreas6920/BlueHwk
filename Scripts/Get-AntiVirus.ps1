function Get-AntiVirus {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('HitmanPro', 'Malwarebytes', 'Emsisoft', 'Stinger')]
        [string]$Name
    )

    $Url = switch ($Name) {
        'HitmanPro' {'https://dl.surfright.nl/HitmanPro_x64.exe'}
        'Malwarebytes' {'https://data-cdn.mbamupdates.com/web/mb5-setup-consumer/MBSetup.exe:MBSetup-3.3.exe'}
        'Emsisoft' {'https://dl.emsisoft.com/EmsisoftEmergencyKit.exe'}
        'Stinger' {'https://downloadcenter.trellix.com/products/mcafee-avert/Stinger/stinger64.exe'}
    }

    if ($Name -eq 'Stinger') {
        Write-Host 'Review the Trellix license before downloading:' -ForegroundColor Cyan
        Write-Host 'https://www.trellix.com/downloads/free-tools/terms-of-use/?url=https://downloadcenter.trellix.com/products/mcafee-avert/Stinger/stinger64.exe'
        if ((Read-Host 'Type YES if you accept the terms') -ine 'YES') {
            Write-Host 'Download cancelled.' -ForegroundColor Yellow
            return
        }
    }

    $Desktop = [Environment]::GetFolderPath('Desktop')
    if (-not $Desktop -or -not (Test-Path -LiteralPath $Desktop -PathType Container)) {throw 'The Desktop folder is unavailable.'}
    $FileName = Split-Path $Url -Leaf
    if ($Name -eq 'Malwarebytes') {$FileName = ($FileName -split ':')[-1]}
    $FilePath = Join-Path -Path $Desktop -ChildPath $FileName
    $Reserved = $false
    $Downloaded = $false
    $WebClient = $null
    try {
        $Reservation = [IO.File]::Open($FilePath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $Reservation.Dispose()
        $Reserved = $true
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $WebClient = New-Object Net.WebClient
        Write-Host "Downloading $Name..." -ForegroundColor Cyan
        $WebClient.DownloadFile($Url, $FilePath)

        $Stream = [IO.File]::OpenRead($FilePath)
        try {$ValidExecutable = $Stream.ReadByte() -eq 0x4D -and $Stream.ReadByte() -eq 0x5A}
        finally {$Stream.Dispose()}
        if (-not $ValidExecutable) {throw 'The downloaded response is not a Windows executable.'}

        if ($Name -in @('HitmanPro', 'Emsisoft')) {
            $Signature = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction Stop
            $ExpectedSigner = if ($Name -eq 'HitmanPro') {'(?i)(?:^|,\s*)O=Sophos (?:Ltd|Limited)(?:,|$)'} else {'(?i)(?:^|,\s*)(?:O|CN)="?Emsisoft\b'}
            if ($Signature.Status -ne 'Valid' -or -not $Signature.SignerCertificate -or $Signature.SignerCertificate.Subject -notmatch $ExpectedSigner) {
                throw "The downloaded $Name file does not have a valid vendor signature."
            }
        }
        $Downloaded = $true
        Write-Host "$Name downloaded to '$FilePath'." -ForegroundColor Green
        if ($Name -in @('HitmanPro', 'Emsisoft')) {
            Start-Process -FilePath $FilePath -WorkingDirectory $Desktop -ErrorAction Stop | Out-Null
            Write-Host "$Name started." -ForegroundColor Green
        }
    }
    catch {
        if ($Reserved -and -not $Downloaded) {Remove-Item -LiteralPath $FilePath -Force -ErrorAction SilentlyContinue}
        if ($Downloaded -and $Name -in @('HitmanPro', 'Emsisoft')) {throw "$Name was downloaded to '$FilePath' but could not be started: $($_.Exception.Message)"}
        if ($Name -eq 'HitmanPro') {
            throw "HitmanPro download or verification failed: $($_.Exception.Message) Download manually from https://www.sophos.com/en-us/products/hitmanpro/downloads."
        }
        throw "Could not download $Name`: $($_.Exception.Message)"
    }
    finally {if ($WebClient) {$WebClient.Dispose()}}
}