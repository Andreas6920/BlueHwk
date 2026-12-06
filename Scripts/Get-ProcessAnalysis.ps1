function Get-ProcessAnalysis {
    [CmdletBinding()]
    param([switch]$SuspiciousOnly)

    $Processes = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    $ProcessIndex = @{}
    foreach ($Process in $Processes) {$ProcessIndex[[int]$Process.ProcessId] = $Process}

    $OwnerIndex = @{}
    try {
        foreach ($Process in @(Get-Process -IncludeUserName -ErrorAction Stop)) {
            $OwnerIndex[[int]$Process.Id] = $Process.UserName
        }
    }
    catch {Write-Warning "Process owners are unavailable: $($_.Exception.Message)"}

    $ConnectionIndex = @{}
    $ConnectionsAvailable = $true
    try {
        foreach ($Connection in @(Get-NetTCPConnection -State Established -ErrorAction Stop)) {
            $ProcessId = [int]$Connection.OwningProcess
            if (-not $ConnectionIndex.ContainsKey($ProcessId)) {$ConnectionIndex[$ProcessId] = [System.Collections.Generic.List[string]]::new()}
            $ConnectionIndex[$ProcessId].Add(('{0}:{1}' -f $Connection.RemoteAddress, $Connection.RemotePort))
        }
    }
    catch {
        $ConnectionsAvailable = $false
        Write-Warning "TCP connections are unavailable: $($_.Exception.Message)"
    }

    $FileCache = @{}
    $SystemDirectory = Join-Path $env:SystemRoot 'System32'
    $SystemNames = @('svchost.exe', 'lsass.exe', 'wininit.exe', 'services.exe', 'csrss.exe', 'smss.exe', 'winlogon.exe')
    $Results = foreach ($Process in $Processes) {
        $ProcessId = [int]$Process.ProcessId
        $ParentId = [int]$Process.ParentProcessId
        $FilePath = [string]$Process.ExecutablePath
        $CommandLine = [string]$Process.CommandLine
        $Parent = $ProcessIndex[$ParentId]
        if ($Parent -and (-not $Process.CreationDate -or -not $Parent.CreationDate -or $Parent.CreationDate -gt $Process.CreationDate)) {$Parent = $null}
        $Indicators = [System.Collections.Generic.List[string]]::new()

        $FileInfo = $null
        if ($FilePath) {
            if (-not $FileCache.ContainsKey($FilePath)) {
                $SignatureStatus = 'Unknown'
                $SHA256 = $null
                $FileError = $null
                if ($FilePath -match '^\\\\') {$FileError = 'Network paths are not inspected automatically'}
                else {
                    try {$SignatureStatus = [string](Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction Stop).Status}
                    catch {$FileError = "Signature: $($_.Exception.Message)"}
                    try {$SHA256 = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()}
                    catch {
                        $HashError = "Hash: $($_.Exception.Message)"
                        $FileError = if ($FileError) {"$FileError; $HashError"} else {$HashError}
                    }
                }
                $FileCache[$FilePath] = [pscustomobject]@{SignatureStatus = $SignatureStatus; SHA256 = $SHA256; Error = $FileError}
            }
            $FileInfo = $FileCache[$FilePath]

            if ($FilePath -match '(?i)\\(AppData|Temp|Downloads)\\') {$Indicators.Add('Executable in a user or temporary directory')}
            if ($SystemNames -icontains $Process.Name) {
                $ExpectedPath = Join-Path $SystemDirectory $Process.Name
                if ($FilePath -ine $ExpectedPath) {$Indicators.Add('Windows system process name outside System32')}
            }
            if ($FileInfo.SignatureStatus -eq 'NotSigned') {$Indicators.Add('Executable is not digitally signed')}
            elseif ($FileInfo.SignatureStatus -in @('HashMismatch', 'NotTrusted')) {$Indicators.Add("Signature status: $($FileInfo.SignatureStatus)")}
        }

        if ($Process.Name -match '^(?i:powershell|pwsh)(\.exe)?$' -and $CommandLine -match '(?i)(?:^|\s)-(?:e|enc|encodedcommand)(?:\s|:)') {
            $Indicators.Add('PowerShell uses an encoded command')
        }
        if ($Parent -and $Parent.Name -ieq 'w3wp.exe' -and $Process.Name -match '^(?i:cmd|powershell|pwsh|cscript|wscript|mshta|certutil|rundll32|regsvr32)(\.exe)?$') {
            $Indicators.Add('Shell or utility started by IIS worker process')
        }

        if ($SuspiciousOnly -and $Indicators.Count -eq 0) {continue}
        [pscustomobject]@{
            Name = $Process.Name
            PID = $ProcessId
            ParentPID = $ParentId
            ParentProcess = if ($Parent) {$Parent.Name} else {$null}
            User = $OwnerIndex[$ProcessId]
            FilePath = if ($FilePath) {$FilePath} else {$null}
            CommandLine = if ($CommandLine) {$CommandLine} else {$null}
            CreationDate = $Process.CreationDate
            SignatureStatus = if ($FileInfo) {$FileInfo.SignatureStatus} else {'Unknown'}
            SHA256 = if ($FileInfo) {$FileInfo.SHA256} else {$null}
            FileInspectionError = if ($FileInfo) {$FileInfo.Error} else {'Executable path unavailable'}
            Network = if (-not $ConnectionsAvailable) {'Unknown'} elseif ($ConnectionIndex.ContainsKey($ProcessId)) {$ConnectionIndex[$ProcessId] -join ', '} else {$null}
            Indicators = $Indicators -join '; '
        }
    }
    if ($SuspiciousOnly -and -not $Results) {Write-Host 'No process indicators were detected. Some process data may be unavailable.' -ForegroundColor Yellow}
    return $Results
}