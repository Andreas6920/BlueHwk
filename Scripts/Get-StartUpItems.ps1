function Get-StartUpItems {
    [CmdletBinding()]
    param(
        [switch]$SkipVirusTotalLookup,
        [switch]$IncludeAdditionalPersistence,
        [string]$ApiKey,
        [ValidateSet('StartupItems', 'ScheduledTasks', 'AutomaticServices')]
        [string]$Group
    )

    if ($Group -eq 'ScheduledTasks') {return [pscustomobject]@{ScheduledTasks = @(Get-BlueHwkStartupTasks)}}
    if ($Group -eq 'AutomaticServices') {return [pscustomobject]@{AutomaticServices = @(Get-BlueHwkAutomaticServices)}}

    # Confirm that the shared VirusTotal function is available when enrichment is enabled.
    $VirusTotalCommand = Get-Command Start-VirusTotalLookup -CommandType Function -ErrorAction SilentlyContinue
    if (-not $SkipVirusTotalLookup -and -not $VirusTotalCommand) {
        throw 'Start-VirusTotalLookup is unavailable. Load Scripts/VirusTotal.ps1 before running this analysis.'
    }

    # Resolve the API key once; a missing key is reported in each affected row without stopping local collection.
    $ResolvedApiKey = $null
    $ApiKeyError = $null
    if (-not $SkipVirusTotalLookup) {
        try {$ResolvedApiKey = Get-VirusTotalApiKey -ApiKey $ApiKey}
        catch {$ApiKeyError = $_.Exception.Message}
    }

    # Collect the original startup overview fields before resolving executable names, paths, and file hashes.
    $StartupItems = @(Get-CimInstance -ClassName Win32_StartupCommand -ErrorAction Stop |
        Select-Object -Property Command, Description, User, Location)

    # Reuse one VirusTotal response for duplicate startup entries that point to the same file hash.
    $VirusTotalCache = @{}

    # Extract the executable from quoted paths, unquoted paths, UNC paths, and bare executable names.
    function Resolve-ExecutablePathFromCommand {
        param([string]$CommandLine)

        if ([string]::IsNullOrWhiteSpace($CommandLine)) {return $null}

        # A quoted executable path may contain spaces and should be handled before token-based parsing.
        if ($CommandLine -match '"([^"]+?\.exe)"') {return $Matches[1]}

        # Check command tokens for an executable name that may be resolved through PATH later.
        $Tokens = $CommandLine -split '\s+'
        foreach ($Token in $Tokens) {
            $Candidate = $Token.Trim('"')
            if ($Candidate -match '\.exe$') {return $Candidate}
        }

        # Search the complete command line for an unquoted local or network executable path.
        if ($CommandLine -match '([A-Za-z]:\\[^"\s]+?\.exe)') {return $Matches[1]}
        if ($CommandLine -match '(\\\\[^"\s]+?\\[^"\s]+?\.exe)') {return $Matches[1]}

        return $null
    }

    # Build one compact object per startup item, keeping the original command and location beside file and VT data.
    $StartupResults = foreach ($StartupItem in $StartupItems) {
        $CommandLine = [string]$StartupItem.Command
        $FileName = $null
        $FilePath = $null
        $HashValue = $null
        $SHA256 = $null
        $VirusTotalResult = $null
        $VirusTotalError = $null

        # Expand environment variables and try to resolve the parsed executable to a concrete file path.
        $RawExecutablePath = Resolve-ExecutablePathFromCommand -CommandLine $CommandLine
        if ($RawExecutablePath) {
            $ExpandedPath = [Environment]::ExpandEnvironmentVariables($RawExecutablePath.Trim().Trim('"'))
            $FileName = Split-Path -Path $ExpandedPath -Leaf

            # Resolve paths already present on disk, then fall back to PATH for bare executable names.
            if (Test-Path -LiteralPath $ExpandedPath -PathType Leaf) {
                try {$FilePath = (Resolve-Path -LiteralPath $ExpandedPath -ErrorAction Stop).ProviderPath}
                catch {$FilePath = $ExpandedPath}
            }
            elseif ($ExpandedPath -notmatch '[\\/]') {
                $Application = Get-Command -Name $ExpandedPath -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($Application) {$FilePath = $Application.Source}
            }
        }

        if ($FilePath -and (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
            try {
                # Expose the file-specific SHA256 in both hash fields for VirusTotal and local review.
                $SHA256 = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                $HashValue = $SHA256
            }
            catch {
                $VirusTotalError = "File hash failed: $($_.Exception.Message)"
            }
        }
        # Only send an actual file SHA256 to VirusTotal; never submit a hash made from command-line text.
        if (-not $SkipVirusTotalLookup -and $SHA256) {
            if ($ApiKeyError) {
                $VirusTotalError = $ApiKeyError
            }
            else {
                if (-not $VirusTotalCache.ContainsKey($SHA256)) {
                    try {
                        $VirusTotalCache[$SHA256] = [pscustomobject]@{
                            Result = Start-VirusTotalLookup -FileHash $SHA256 -ApiKey $ResolvedApiKey
                            Error = $null
                        }
                    }
                    catch {
                        $VirusTotalCache[$SHA256] = [pscustomobject]@{
                            Result = $null
                            Error = $_.Exception.Message
                        }
                    }
                }

                $CachedLookup = $VirusTotalCache[$SHA256]
                $VirusTotalResult = $CachedLookup.Result
                $VirusTotalError = $CachedLookup.Error
            }
        }

        # Return the requested single-item view with concise VirusTotal naming and blank values when not available.
        [PSCustomObject]@{
            Command       = $StartupItem.Command
            Description   = $StartupItem.Description
            User          = $StartupItem.User
            Location      = $StartupItem.Location
            HashValue     = $HashValue
            Filename      = $FileName
            FilePath      = $FilePath
            SHA256        = $SHA256
            KnownToVT     = $VirusTotalResult.KnownToVirusTotal
            Harmless      = $VirusTotalResult.Harmless
            Malicious     = $VirusTotalResult.Malicious
            Suspicious    = $VirusTotalResult.Suspicious
            Undetected    = $VirusTotalResult.Undetected
            Timeout       = $VirusTotalResult.Timeout
            Permalink     = $VirusTotalResult.Permalink
            Source        = if ($VirusTotalError) {"VT-Error: $VirusTotalError"} elseif ($VirusTotalResult) {$VirusTotalResult.Source} else {$null}
        }
    }

    if ($Group -eq 'StartupItems') {return [pscustomobject]@{StartupItems = @($StartupResults)}}
    if (-not $IncludeAdditionalPersistence) {return $StartupResults}

    return [pscustomobject]@{
        StartupItems = @($StartupResults)
        ScheduledTasks = @(Get-BlueHwkStartupTasks)
        AutomaticServices = @(Get-BlueHwkAutomaticServices)
    }
}

function Get-BlueHwkStartupTasks {
    # Collect enabled scheduled tasks that have a logon or system-start trigger, without querying task actions online.
    $ScheduledTaskResults = @()
    try {
        $ScheduledTaskResults = @(foreach ($Task in @(Get-ScheduledTask -ErrorAction Stop)) {
            if ([string]$Task.State -eq 'Disabled') {continue}
            $TriggerTypes = @(
                foreach ($Trigger in @($Task.Triggers)) {
                    if (-not $Trigger) {continue}
                    $TriggerClass = [string]$Trigger.CimClass.CimClassName
                    if ($TriggerClass -match '(?i)LogonTrigger$') {'Logon'}
                    elseif ($TriggerClass -match '(?i)BootTrigger$') {'Startup'}
                }
            ) | Sort-Object -Unique
            if (-not $TriggerTypes) {continue}

            $Actions = @(
                foreach ($Action in @($Task.Actions)) {
                    $Command = [string]$Action.Execute
                    $Arguments = [string]$Action.Arguments
                    if ($Arguments) {"$Command $Arguments".Trim()} else {$Command}
                }
            )
            [pscustomobject]@{
                TaskName = $Task.TaskName
                TaskPath = $Task.TaskPath
                State = $Task.State
                TriggerTypes = $TriggerTypes -join ', '
                RunAsUser = $Task.Principal.UserId
                RunLevel = $Task.Principal.RunLevel
                Actions = $Actions -join ' | '
            }
        })
    }
    catch {Write-Warning "Scheduled tasks could not be collected: $($_.Exception.Message)"}
    return $ScheduledTaskResults
}

function Get-BlueHwkAutomaticServices {
    # Collect services configured to start automatically; do not start, stop, or modify them.
    $AutomaticServiceResults = @()
    try {
        $AutomaticServiceResults = @(Get-CimInstance -ClassName Win32_Service -Filter "StartMode = 'Auto'" -ErrorAction Stop |
            Select-Object -Property Name, DisplayName, StartMode, DelayedAutoStart, State, StartName, ProcessId, PathName)
    }
    catch {Write-Warning "Automatic services could not be collected: $($_.Exception.Message)"}

    return $AutomaticServiceResults
}