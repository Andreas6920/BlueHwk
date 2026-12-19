# SYSTEM PREPARATION

    # Allow this PowerShell process to evaluate the downloaded entry script without changing the machine or user policy.
    # This process-scoped setting is intentionally established before any download, script evaluation, or privilege check.
        Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force -ErrorAction Stop

# ADMINISTRATOR ELEVATION

    # Check the security token of the current Windows identity before displaying a menu that may later run administrative tools.
        $IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $IsAdmin) {
    # irm | iex does not provide a stable local script path that can be relaunched with RunAs.
    # Download a temporary copy of this entry script so the elevated PowerShell process can start it with -File.
        $LauncherUrl = 'https://raw.githubusercontent.com/Andreas6920/BlueHwk/main/BlueHwk.ps1'
        $LauncherFile = Join-Path $env:TEMP ("BlueHwk-Elevated-{0}.ps1" -f [Guid]::NewGuid())

    try {
        # Fetch only the small entry script at startup; category menus and tools remain unloaded until selected.
        Invoke-RestMethod -Uri $LauncherUrl -OutFile $LauncherFile -UseBasicParsing -ErrorAction Stop

        # Start a profile-free elevated process and apply Bypass only to that new PowerShell process.
        $Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$LauncherFile`""
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $Arguments -ErrorAction Stop | Out-Null
    }
    catch {
        # Remove a partially downloaded launcher if either the download or the UAC relaunch fails.
        Remove-Item -LiteralPath $LauncherFile -Force -ErrorAction SilentlyContinue
        throw "BlueHwk could not start elevated: $($_.Exception.Message)"
    }

    # Do not continue in the original unelevated process or display a second copy of the menu.
    return
}

# ON-DEMAND CONTENT AND SESSION CACHES

    # Keep one repository base URL so menu and tool paths can remain relative and easy to reorganize.
$script:BlueHwkBaseUrl = 'https://raw.githubusercontent.com/Andreas6920/BlueHwk/main'

    # Cache menu definitions and tools in memory for this session; the same selection will not download twice.
$script:BlueHwkScriptCache = @{}

# Resolve one dated log directory at startup so the banner and CSV exports always refer to the same location.
$script:BlueHwkLogRoot = [Environment]::GetFolderPath('Desktop')
if (-not $script:BlueHwkLogRoot -or -not (Test-Path -LiteralPath $script:BlueHwkLogRoot -PathType Container)) {
    $script:BlueHwkLogRoot = Join-Path $env:ProgramData 'BlueHwk'
}
$script:BlueHwkLogDirectory = Join-Path $script:BlueHwkLogRoot ("{0}_Logs_{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyy_MM_dd'))

# Load the ASCII banner locally when running from the repository, or fetch the single asset for irm | iex and UAC launches.
$BlueHwkLogoPath = if ($PSScriptRoot) {Join-Path $PSScriptRoot 'assets\ascii-bluehwk.txt'} else {$null}
if ($BlueHwkLogoPath -and (Test-Path -LiteralPath $BlueHwkLogoPath -PathType Leaf)) {
    $BlueHwkLogo = Get-Content -LiteralPath $BlueHwkLogoPath -Raw -Encoding UTF8
}
else {
    $BlueHwkLogoUrl = "$script:BlueHwkBaseUrl/assets/ascii-bluehwk.txt"
    try {$BlueHwkLogo = Invoke-RestMethod -Uri $BlueHwkLogoUrl -ErrorAction Stop}
    catch {
        Write-Warning "Could not load the BlueHwk ASCII logo: $($_.Exception.Message)"
        $BlueHwkLogo = $null
    }
}

# Retrieve and cache a remote script only after a menu selection requires that file.
function Get-BlueHwkRemoteScript {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    # Build the remote URL from the repository root and the module or script's repository-relative path.
    $Url = "$script:BlueHwkBaseUrl/$Path"
    if (-not $script:BlueHwkScriptCache.ContainsKey($Url)) {
        # Download the selected file once per session and retain its text for later selections.
        $Code = Invoke-RestMethod -Uri $Url -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($Code)) {throw "The requested file '$Path' was empty."}
        $script:BlueHwkScriptCache[$Url] = [string]$Code
    }

    return $script:BlueHwkScriptCache[$Url]
}

# Load the selected module definition and dispatch it as a submenu, a single script, or a planned item.
function Invoke-BlueHwkModule {
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$MenuItem,
        [string]$ParentLogFolder
    )

    try {
        # Each main-menu entry is backed by one module file; only the selected module is downloaded.
        $ModuleCode = Get-BlueHwkRemoteScript -Path $MenuItem.Path
        $Module = & ([scriptblock]::Create($ModuleCode))
        if (-not $Module.Title -or -not $Module.Mode) {throw "Module '$($MenuItem.Path)' returned an invalid definition."}
        $LogFolder = if ($Module.LogFolder) {[string]$Module.LogFolder} else {$ParentLogFolder}

        switch ($Module.Mode) {
            'Menu' {return (Show-BlueHwkMenu -Menu $Module -LogFolder $LogFolder)}
            'Script' {Invoke-BlueHwkScript -ScriptItem $Module -LogFolder $LogFolder}
            'Planned' {Write-Host "'$($Module.Title)' is planned but not available yet." -ForegroundColor Yellow}
            default {throw "Module '$($MenuItem.Path)' has unsupported mode '$($Module.Mode)'."}
        }
    }
    catch {
        Write-Host "Could not load '$($MenuItem.Title)': $($_.Exception.Message)" -ForegroundColor Red
    }
}

# Load a copied script, dot-source its function definitions in an isolated call scope, and invoke the requested function.
function Invoke-BlueHwkScript {
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$ScriptItem,
        [string]$LogFolder
    )

    if ($ScriptItem.Status -ne 'Ready') {
        Write-Host "'$($ScriptItem.Title)' is planned but not available yet." -ForegroundColor Yellow
        return
    }

    # Build parameters for scripts that need an IP address or a VirusTotal file path/hash.
    $BoundParameters = @{}
    switch ($ScriptItem.Prompt) {
        'IpAddress' {
            $BoundParameters.IpAddress = Read-Host 'Enter one IP address or a comma-separated list of IP addresses'
        }
        'NetworkIPAddress' {
            $BoundParameters.IPAddress = Read-Host 'Enter IP address(es) or a path to a CSV or TXT file'
        }
        'VirusTotal' {
            $Target = Read-Host 'Enter a file path or a 64-character SHA256 hash'
            if ($Target -match '^[A-Fa-f0-9]{64}$') {
                $BoundParameters.FileHash = $Target
            }
            else {
                $BoundParameters.Path = $Target
            }
        }
    }

    # Apply module-supplied parameters after interactive inputs so one script can be reused by different menu actions.
    if ($ScriptItem.Parameters) {
        foreach ($ParameterName in $ScriptItem.Parameters.Keys) {
            $BoundParameters[$ParameterName] = $ScriptItem.Parameters[$ParameterName]
        }
    }

    # Load declared function-library dependencies before the selected script in the same child scope.
    $DependencySources = foreach ($DependencyPath in @($ScriptItem.Dependencies)) {
        if (-not [string]::IsNullOrWhiteSpace($DependencyPath)) {
            Get-BlueHwkRemoteScript -Path $DependencyPath
        }
    }

    # Retrieve the original copied script without modifying or rewriting its source text.
    $ScriptCode = Get-BlueHwkRemoteScript -Path $ScriptItem.Path

    # A child scriptblock scope keeps each copied script's function definitions isolated from other menu actions.
    $ScriptRunner = {
        param($SourceCode, $FunctionName, $Parameters, $DependencyScripts)
        foreach ($DependencyScript in $DependencyScripts) {
            . ([scriptblock]::Create([string]$DependencyScript))
        }
        . ([scriptblock]::Create($SourceCode))
        $Function = Get-Command -Name $FunctionName -CommandType Function -ErrorAction Stop
        & $Function @Parameters
    }

    $Results = @(& $ScriptRunner $ScriptCode $ScriptItem.Function $BoundParameters @($DependencySources))
    if ($ScriptItem.ResultGroups -and $Results.Count -eq 1) {
        $EffectiveLogFolder = if ($ScriptItem.NoLog) {$null} elseif ($ScriptItem.LogFolder) {[string]$ScriptItem.LogFolder} else {$LogFolder}
        $LogDirectory = $null
        if ($EffectiveLogFolder) {
            $LogDirectory = Join-Path $script:BlueHwkLogDirectory $EffectiveLogFolder
            New-Item -Path $LogDirectory -ItemType Directory -Force -ErrorAction Stop | Out-Null
        }

        foreach ($Group in $ScriptItem.ResultGroups) {
            $GroupResults = @($Results[0].PSObject.Properties[[string]$Group.Property].Value)
            Write-Host "`n$($Group.Title)" -ForegroundColor Cyan
            if ($GroupResults.Count -eq 0) {
                Write-Host "No $($Group.Title.ToLowerInvariant()) found." -ForegroundColor Yellow
                continue
            }

            if ($LogDirectory) {
                $SafeTitle = ([string]$Group.LogName) -replace '[^A-Za-z0-9_-]', '_'
                $FileStem = "{0}_{1}" -f $SafeTitle, (Get-Date -Format 'HHmmss')
                $CsvPath = Join-Path $LogDirectory "$FileStem.csv"
                $Counter = 1
                while (Test-Path -LiteralPath $CsvPath) {
                    $Counter++
                    $CsvPath = Join-Path $LogDirectory ("{0}_{1}.csv" -f $FileStem, $Counter)
                }
                $GroupResults | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 -NoClobber -ErrorAction Stop
            }

            if ($Group.View -eq 'List') {
                foreach ($Result in $GroupResults) {
                    $HighlightColor = $null
                    foreach ($Property in @($Group.HighlightAboveOneProperties)) {
                        if (-not $Property) {continue}
                        $Count = 0
                        if ([int]::TryParse([string]($Result.$Property), [ref]$Count) -and $Count -gt 1) {$HighlightColor = 'Red'; break}
                    }
                    if (-not $HighlightColor -and $Group.HighlightFalseProperty) {
                        $Value = $Result.($Group.HighlightFalseProperty)
                        if ($Value -is [bool] -and -not $Value) {$HighlightColor = 'Yellow'}
                    }
                    if ($HighlightColor) {Write-Host ($Result | Format-List | Out-String) -ForegroundColor $HighlightColor}
                    else {$Result | Format-List | Out-Host}
                }
            }
            elseif ($Group.DisplayProperties) {$GroupResults | Format-Table -Property $Group.DisplayProperties -AutoSize | Out-Host}
            else {$GroupResults | Format-Table -AutoSize | Out-Host}

            if ($LogDirectory) {Write-Host "Results saved to '$CsvPath'." -ForegroundColor Green}
        }
        return
    }

    if ($Results.Count -gt 0) {
        # Create a category subfolder and CSV only when this investigative module explicitly requests logging.
        $EffectiveLogFolder = if ($ScriptItem.NoLog) {$null} elseif ($ScriptItem.LogFolder) {[string]$ScriptItem.LogFolder} else {$LogFolder}
        if ($EffectiveLogFolder) {
            $LogDirectory = Join-Path $script:BlueHwkLogDirectory $EffectiveLogFolder
            New-Item -Path $LogDirectory -ItemType Directory -Force -ErrorAction Stop | Out-Null

            # Use the configured log name or module title and a timestamp to avoid replacing an earlier result file.
            $LogName = if ($ScriptItem.LogName) {[string]$ScriptItem.LogName} else {[string]$ScriptItem.Title}
            if ($ScriptItem.LogNameWhenProperty -and $Results[0].PSObject.Properties[[string]$ScriptItem.LogNameWhenProperty.Property]) {$LogName = [string]$ScriptItem.LogNameWhenProperty.Name}
            $SafeTitle = $LogName -replace '[^A-Za-z0-9_-]', '_'
            $FileStem = "{0}_{1}" -f $SafeTitle, (Get-Date -Format 'HHmmss')
            $CsvPath = Join-Path $LogDirectory "$FileStem.csv"
            $Counter = 1
            while (Test-Path -LiteralPath $CsvPath) {
                $Counter++
                $CsvPath = Join-Path $LogDirectory ("{0}_{1}.csv" -f $FileStem, $Counter)
            }
            $Results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 -NoClobber -ErrorAction Stop
        }

        # Use list formatting for modules with many or long fields so values such as command lines are not truncated.
        # Send formatted rows directly to the host so a parent module's navigation-result assignment cannot swallow them.
        if ($ScriptItem.View -eq 'List' -and ($ScriptItem.HighlightFalseProperty -or $ScriptItem.HighlightAboveOneProperties)) {
            foreach ($Result in $Results) {
                $HighlightColor = $null
                foreach ($Property in @($ScriptItem.HighlightAboveOneProperties)) {
                    if (-not $Property) {continue}
                    $Count = 0
                    if ([int]::TryParse([string]($Result.$Property), [ref]$Count) -and $Count -gt 1) {
                        $HighlightColor = 'Red'
                        break
                    }
                }
                if (-not $HighlightColor -and $ScriptItem.HighlightFalseProperty) {
                    $Value = $Result.($ScriptItem.HighlightFalseProperty)
                    if ($Value -is [bool] -and -not $Value) {$HighlightColor = 'Yellow'}
                }
                if ($HighlightColor) {Write-Host ($Result | Format-List | Out-String) -ForegroundColor $HighlightColor}
                else {$Result | Format-List | Out-Host}
            }
        }
        elseif ($ScriptItem.View -eq 'List') {$Results | Format-List | Out-Host}
        elseif ($ScriptItem.View -eq 'Raw' -and $ScriptItem.DisplayProperty) {$Results | ForEach-Object { $_.($ScriptItem.DisplayProperty) } | Out-Host}
        elseif ($ScriptItem.DisplayProperties) {$Results | Format-Table -Property $ScriptItem.DisplayProperties -AutoSize | Out-Host}
        else {$Results | Format-Table -AutoSize | Out-Host}

        # Report the CSV location only for modules configured to retain investigative results.
        if ($EffectiveLogFolder) {Write-Host "Results saved to '$CsvPath'." -ForegroundColor Green}
    }
}

# Display a consistent pause prompt and wait for one key without requiring the user to press Enter.
function Wait-BlueHwkForKey {
    param([string]$Message = 'Press any key to continue...')

    Write-Host $Message -ForegroundColor Gray
    $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
}

# Render a menu and handle its choices; returning from a nested call naturally brings the user back to its parent.
function Show-BlueHwkMenu {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [pscustomobject]$Menu,
        [switch]$IsMainMenu,
        [string]$LogFolder
    )

    # Re-display the current menu after each action until the user chooses Back or Exit.
    $Separator = '=' * 64
    $ItemFormat = '      {0,-4}  {1}'
    while ($true) {
        Clear-Host
        $Banner = if ($Menu.Banner) {$Menu.Banner} else {$BlueHwkLogo}
        if ($Banner) {
            # Surround the cyan ASCII logo with one blank line on each side.
            Write-Host ''
            Write-Host $Banner.TrimEnd("`r", "`n") -ForegroundColor Cyan
            Write-Host ''
        }

        # Show aligned information lines between two cyan separators; submenus show where they are instead of the version.
        # The log line shows the inherited module log directory so the user knows where its investigation results are stored.
        $MenuLogDirectory = if ($LogFolder) {Join-Path $script:BlueHwkLogDirectory $LogFolder} else {$script:BlueHwkLogDirectory}
        Write-Host $Separator -ForegroundColor Cyan
        if ($IsMainMenu) {Write-Host '  Version  : 0.2'}
        else {Write-Host "  Location : Main Menu > $($Menu.Title)"}
        Write-Host "  Logs     : $MenuLogDirectory"
        Write-Host '  Creator  : Andreas6920 | https://github.com/Andreas6920/'
        Write-Host $Separator -ForegroundColor Cyan
        Write-Host ''

        $CurrentSection = $null
        $DisplayedMenuItem = $false
        foreach ($Item in $Menu.Items) {
            if ($Item.Section -and $Item.Section -ne $CurrentSection) {
                if ($DisplayedMenuItem) {Write-Host ''}
                Write-Host "  $($Item.Section)" -ForegroundColor Cyan
                $CurrentSection = $Item.Section
            }

            $Label = if ($Item.Status -eq 'Planned') {"$($Item.Title) (planned)"} else {$Item.Title}
            Write-Host ($ItemFormat -f "[$($Item.Key)]", $Label)
            $DisplayedMenuItem = $true
        }

        Write-Host ''
        $BackLabel = if ($IsMainMenu) {'Exit'} else {'Go back to main menu'}
        Write-Host ($ItemFormat -f '[0]', $BackLabel) -ForegroundColor Yellow
        Write-Host ''
        Write-Host $Separator -ForegroundColor Cyan
        Write-Host ''

        Write-Host '  Select an option > ' -NoNewline
        $Selection = ([string](Read-Host)).Trim()
        # Return from the whole submenu chain without pausing, while keeping main-menu exit local to the entrypoint.
        if ($Selection -eq '0') {
            if ($IsMainMenu) {return}
            return 'BackToMain'
        }

        $SelectedItem = $Menu.Items | Where-Object {$_.Key -eq $Selection} | Select-Object -First 1
        if (-not $SelectedItem) {
            Write-Host 'Invalid selection.' -ForegroundColor Red
            Wait-BlueHwkForKey
            continue
        }

        # Both menu levels can open modules or execute scripts.
        switch ($SelectedItem.Type) {
            'Module' {
                $NavigationResult = Invoke-BlueHwkModule -MenuItem $SelectedItem -ParentLogFolder $LogFolder
                if ($NavigationResult -eq 'BackToMain') {
                    if ($IsMainMenu) {continue}
                    return 'BackToMain'
                }
                Wait-BlueHwkForKey
            }
            'Script' {
                try {Invoke-BlueHwkScript -ScriptItem $SelectedItem -LogFolder $LogFolder}
                catch {Write-Host "Could not run '$($SelectedItem.Title)': $($_.Exception.Message)" -ForegroundColor Red}
                Wait-BlueHwkForKey
            }
            default {
                Write-Host 'This menu option is not configured.' -ForegroundColor Yellow
                Wait-BlueHwkForKey
            }
        }
    }
}

# Quick Triage opens modules; the other sections dispatch scripts directly.
$MainMenu = [pscustomobject]@{
    Title = 'Main menu'
    Banner = $BlueHwkLogo
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Processes & Persistence'; Type = 'Module'; Section = 'Quick Triage'; Path = 'Modules/ProcessesAndPersistence.ps1'}
        [pscustomobject]@{Key = '2'; Title = 'Network Information'; Type = 'Module'; Path = 'Modules/NetworkInformation.ps1'}
        [pscustomobject]@{Key = '3'; Title = 'Event Log Analysis'; Type = 'Module'; Path = 'Modules/EventLogAnalysis.ps1'}
        [pscustomobject]@{Key = '4'; Title = 'User & Account Information'; Type = 'Module'; Path = 'Modules/UserAndAccountInformation.ps1'}
        [pscustomobject]@{Key = '5'; Title = 'System Information'; Type = 'Module'; Path = 'Modules/SystemInformation.ps1'}

        [pscustomobject]@{Key = '10'; Title = 'Hayabusa'; Type = 'Script'; Section = 'Deep Triage'; Status = 'Planned'}
        [pscustomobject]@{Key = '11'; Title = 'Magnet RESPONSE'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '12'; Title = 'Magnet RESPONSE + RAM'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '13'; Title = 'RAM dump (WinPmem)'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '14'; Title = 'HollowsHunter'; Type = 'Script'; Status = 'Planned'}

        [pscustomobject]@{Key = '20'; Title = 'Isolate device (Internet only)'; Type = 'Script'; Section = 'Isolation'; Status = 'Ready'; Path = 'Scripts/Stop-NetworkConnection.ps1'; Function = 'Stop-NetworkConnection'; Dependencies = @('Scripts/Start-NetworkConnection.ps1'); Parameters = @{All = $true}; NoLog = $true}
        [pscustomobject]@{Key = '21'; Title = 'Isolate with tunnel - ZeroTier'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '22'; Title = 'Reopen firewall'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-NetworkConnection.ps1'; Function = 'Start-NetworkConnection'; Parameters = @{All = $true}; NoLog = $true}
        [pscustomobject]@{Key = '23'; Title = 'Block an IP'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Stop-NetworkConnection.ps1'; Function = 'Stop-NetworkConnection'; Dependencies = @('Scripts/Start-NetworkConnection.ps1'); Prompt = 'NetworkIPAddress'; NoLog = $true}
        [pscustomobject]@{Key = '24'; Title = 'Unblock an IP'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-NetworkConnection.ps1'; Function = 'Start-NetworkConnection'; Prompt = 'NetworkIPAddress'; NoLog = $true}

        [pscustomobject]@{Key = '30'; Title = 'Sophos HitmanPro'; Type = 'Script'; Section = 'Eradication'; Status = 'Ready'; Path = 'Scripts/Get-AntiVirus.ps1'; Function = 'Get-AntiVirus'; Parameters = @{Name = 'HitmanPro'}; NoLog = $true}
        [pscustomobject]@{Key = '31'; Title = 'Malwarebytes'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-AntiVirus.ps1'; Function = 'Get-AntiVirus'; Parameters = @{Name = 'Malwarebytes'}; NoLog = $true}
        [pscustomobject]@{Key = '32'; Title = 'Emsisoft Emergency Kit'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-AntiVirus.ps1'; Function = 'Get-AntiVirus'; Parameters = @{Name = 'Emsisoft'}; NoLog = $true}
        [pscustomobject]@{Key = '33'; Title = 'ESET Online Scanner'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '34'; Title = 'Microsoft Safety Scanner'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '35'; Title = 'Tron'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '36'; Title = 'Microsoft Defender full scan'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '37'; Title = 'Microsoft Defender offline scan'; Type = 'Script'; Status = 'Planned'}

        [pscustomobject]@{Key = '40'; Title = 'Event logging enhancement'; Type = 'Script'; Section = 'Hardening'; Status = 'Planned'}
        [pscustomobject]@{Key = '41'; Title = 'Install Sysmon'; Type = 'Script'; Status = 'Planned'}
    )
}

    # Start the user interface after bootstrap and menu handlers are ready.
        Show-BlueHwkMenu -Menu $MainMenu -IsMainMenu

# Remove only the uniquely named temporary copy created for UAC relaunch, once the elevated menu has closed.
if ($PSCommandPath -and (Split-Path -Leaf $PSCommandPath) -like 'BlueHwk-Elevated-*.ps1') {
    Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
}