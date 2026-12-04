function Analyze-StartupItems {
    [CmdletBinding()]
    param(
        [switch]$SkipVirusTotalLookup,
        [string]$ApiKey
    )

    # Check that the shared VirusTotal lookup function is available when reputation enrichment is requested.
    $VirusTotalCommand = Get-Command Start-VirusTotalLookup -CommandType Function -ErrorAction SilentlyContinue
    if (-not $SkipVirusTotalLookup -and -not $VirusTotalCommand) {
        throw 'Start-VirusTotalLookup is unavailable. Load Scripts/VirusTotal.ps1 before running this analysis.'
    }

    # Resolve the API key once so a missing key is reported in the results without stopping startup collection.
    $ResolvedApiKey = $null
    $ApiKeyError = $null
    if (-not $SkipVirusTotalLookup) {
        try {$ResolvedApiKey = Get-VirusTotalApiKey -ApiKey $ApiKey}
        catch {$ApiKeyError = $_.Exception.Message}
    }

    # Collect Windows startup command entries before resolving their executable paths and file hashes.
    $StartupItems = @(Get-CimInstance -ClassName Win32_StartupCommand -ErrorAction Stop |
        Select-Object -Property Command, Description, User, Location)

    # Cache reputation results by file hash so repeated startup entries do not repeat the same API request.
    $VirusTotalCache = @{}

    # Extract the executable path from common quoted, unquoted, local, and UNC startup command formats.
    function Resolve-ExecutablePathFromCommand {
        param([string]$CommandLine)

        if ([string]::IsNullOrWhiteSpace($CommandLine)) {return $null}

        # Try a quoted executable path first, since it can safely contain spaces.
        if ($CommandLine -match '"([^"]+?\.exe)"') {return $Matches[1]}

        # Check whitespace-separated tokens for an unquoted executable path.
        $Tokens = $CommandLine -split '\s+'
        foreach ($Token in $Tokens) {
            $Candidate = $Token.Trim('"')
            if ($Candidate -match '\.exe$') {return $Candidate}
        }

        # Search the full command line for a drive-letter or UNC executable path.
        if ($CommandLine -match '([A-Za-z]:\\[^"\s]+?\.exe)') {return $Matches[1]}
        if ($CommandLine -match '(\\\\[^"\s]+?\\[^"\s]+?\.exe)') {return $Matches[1]}

        return $null
    }

    # Build one result row per startup item and enrich only real files with VirusTotal reputation data.
    $StartupResults = foreach ($StartupItem in $StartupItems) {
        $CommandLine = [string]$StartupItem.Command
        $ExecutablePath = $null
        $HashValue = $null
        $HashSource = $null
        $VirusTotalResult = $null
        $VirusTotalError = $null
        $VirusTotalStatus = if ($SkipVirusTotalLookup) {'Skipped by request'} else {'Not checked'}

        # Resolve environment variables and common quote variations before deciding whether the path is a file.
        $RawExecutablePath = Resolve-ExecutablePathFromCommand -CommandLine $CommandLine
        if ($RawExecutablePath) {
            $ExpandedPath = [Environment]::ExpandEnvironmentVariables($RawExecutablePath)
            $Candidates = @($ExpandedPath, $ExpandedPath.Trim('"').Trim()) | Select-Object -Unique

            foreach ($Candidate in $Candidates) {
                if (-not (Test-Path -LiteralPath $Candidate -PathType Leaf)) {continue}
                try {
                    $ExecutablePath = (Resolve-Path -LiteralPath $Candidate -ErrorAction Stop).ProviderPath
                    break
                }
                catch {
                    $ExecutablePath = $null
                }
            }
        }

        # Hash file contents when the executable exists; otherwise keep the original command-line hash fallback.
        if ($ExecutablePath) {
            try {
                $HashValue = (Get-FileHash -LiteralPath $ExecutablePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                $HashSource = 'SHA256'
            }
            catch {
                $VirusTotalError = "File hash failed: $($_.Exception.Message)"
                $HashSource = 'Unavailable'
            }
        }
        else {
            $CommandBytes = [Text.Encoding]::UTF8.GetBytes($CommandLine)
            $Sha256Provider = [Security.Cryptography.SHA256]::Create()
            try {$CommandHashBytes = $Sha256Provider.ComputeHash($CommandBytes)}
            finally {$Sha256Provider.Dispose()}
            $HashValue = ($CommandHashBytes | ForEach-Object {$_.ToString('x2')}) -join ''
            $HashSource = 'SHA256-String'
        }

        # VirusTotal file lookups are limited to hashes of existing files, never hashes of command-line text.
        if (-not $SkipVirusTotalLookup -and $HashSource -eq 'SHA256') {
            if ($ApiKeyError) {
                $VirusTotalError = $ApiKeyError
                $VirusTotalStatus = 'Unavailable'
            }
            else {
                if (-not $VirusTotalCache.ContainsKey($HashValue)) {
                    try {
                        $VirusTotalCache[$HashValue] = [pscustomobject]@{
                            Result = Start-VirusTotalLookup -FileHash $HashValue -ApiKey $ResolvedApiKey
                            Error = $null
                        }
                    }
                    catch {
                        $VirusTotalCache[$HashValue] = [pscustomobject]@{
                            Result = $null
                            Error = $_.Exception.Message
                        }
                    }
                }

                $CachedLookup = $VirusTotalCache[$HashValue]
                $VirusTotalResult = $CachedLookup.Result
                $VirusTotalError = $CachedLookup.Error
                if ($VirusTotalError) {$VirusTotalStatus = 'Error'}
                elseif ($VirusTotalResult.KnownToVirusTotal) {$VirusTotalStatus = 'Known'}
                else {$VirusTotalStatus = 'Unknown'}
            }
        }
        elseif (-not $SkipVirusTotalLookup -and $HashSource -eq 'SHA256-String') {
            $VirusTotalStatus = 'Skipped: no executable file was resolved'
        }

        # Keep the original startup overview fields and append the file identity and VirusTotal result columns.
        [PSCustomObject]@{
            Command             = $StartupItem.Command
            Description         = $StartupItem.Description
            User                = $StartupItem.User
            Location            = $StartupItem.Location
            ExecutablePath      = $ExecutablePath
            HashValue           = $HashValue
            HashSource          = $HashSource
            VirusTotalStatus    = $VirusTotalStatus
            KnownToVirusTotal   = $VirusTotalResult.KnownToVirusTotal
            Harmless            = $VirusTotalResult.Harmless
            Malicious           = $VirusTotalResult.Malicious
            Suspicious          = $VirusTotalResult.Suspicious
            Undetected          = $VirusTotalResult.Undetected
            Timeout             = $VirusTotalResult.Timeout
            Permalink           = $VirusTotalResult.Permalink
            VirusTotalError     = $VirusTotalError
        }
    }

    return $StartupResults
}