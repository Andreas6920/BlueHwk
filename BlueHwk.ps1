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
        [pscustomobject]$MenuItem
    )

    try {
        # Each main-menu entry is backed by one module file; only the selected module is downloaded.
        $ModuleCode = Get-BlueHwkRemoteScript -Path $MenuItem.Path
        $Module = & ([scriptblock]::Create($ModuleCode))
        if (-not $Module.Title -or -not $Module.Mode) {throw "Module '$($MenuItem.Path)' returned an invalid definition."}

        switch ($Module.Mode) {
            'Menu' {Show-BlueHwkMenu -Menu $Module}
            'Script' {Invoke-BlueHwkScript -ScriptItem $Module}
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
        [pscustomobject]$ScriptItem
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
    if ($Results.Count -gt 0) {
        # Save each tool's structured results in a date-organized folder so the CSV can be reviewed or transferred separately.
        $LogRoot = [Environment]::GetFolderPath('Desktop')
        if (-not $LogRoot -or -not (Test-Path -LiteralPath $LogRoot -PathType Container)) {
            $LogRoot = Join-Path $env:ProgramData 'BlueHwk'
        }

        $LogDirectory = Join-Path $LogRoot ("BlueHwk_Logs_{0}" -f (Get-Date -Format 'yyyy_MM_dd'))
        New-Item -Path $LogDirectory -ItemType Directory -Force -ErrorAction Stop | Out-Null

        # Use the module title and a timestamp in the filename to avoid replacing an earlier result file.
        $SafeTitle = $ScriptItem.Title -replace '[^A-Za-z0-9_-]', '_'
        $CsvPath = Join-Path $LogDirectory ("{0}_{1}.csv" -f $SafeTitle, (Get-Date -Format 'HHmmss_fff'))
        $Results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 -Force -ErrorAction Stop

        # Use list formatting for modules with many or long fields so values such as command lines are not truncated.
        if ($ScriptItem.View -eq 'List') {$Results | Format-List}
        else {$Results | Format-Table -AutoSize}

        # Show where the complete structured result set was saved for follow-up review.
        Write-Host "Results saved to '$CsvPath'." -ForegroundColor Green
    }
}

# Render a menu and handle its choices; returning from a nested call naturally brings the user back to its parent.
function Show-BlueHwkMenu {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [pscustomobject]$Menu,
        [switch]$IsMainMenu
    )

    # Re-display the current menu after each action until the user chooses Back or Exit.
    while ($true) {
        Clear-Host
        Write-Host "BlueHwk | $($Menu.Title)" -ForegroundColor Cyan
        Write-Host ''

        $CurrentSection = $null
        foreach ($Item in $Menu.Items) {
            if ($Item.Section -and $Item.Section -ne $CurrentSection) {
                Write-Host "`n`t$($Item.Section)" -ForegroundColor Cyan
                $CurrentSection = $Item.Section
            }

            $Label = if ($Item.Status -eq 'Planned') {"$($Item.Title) (planned)"} else {$Item.Title}
            Write-Host "  [$($Item.Key)] $Label"
        }

        if ($IsMainMenu) {
            Write-Host '  [0] Exit'
        }
        else {
            Write-Host '  [0] Back to main menu'
        }

        Write-Host ''
        $Selection = Read-Host 'Select an option'
        # Return from this menu level rather than exiting the PowerShell host.
        if ($Selection -eq '0') {return}

        $SelectedItem = $Menu.Items | Where-Object {$_.Key -eq $Selection} | Select-Object -First 1
        if (-not $SelectedItem) {
            Write-Host 'Invalid selection.' -ForegroundColor Red
            [void](Read-Host 'Press Enter to continue')
            continue
        }

        # Main-menu items load modules; module menus can load another module or execute one script.
        switch ($SelectedItem.Type) {
            'Module' {
                Invoke-BlueHwkModule -MenuItem $SelectedItem
                [void](Read-Host 'Press Enter to return to this menu')
            }
            'Script' {
                try {Invoke-BlueHwkScript -ScriptItem $SelectedItem}
                catch {Write-Host "Could not run '$($SelectedItem.Title)': $($_.Exception.Message)" -ForegroundColor Red}
                [void](Read-Host 'Press Enter to return to this menu')
            }
            default {
                Write-Host 'This menu option is not configured.' -ForegroundColor Yellow
                [void](Read-Host 'Press Enter to continue')
            }
        }
    }
}

# Keep the first screen in the small entry script; each selected menu item has its own lazily loaded module.
$MainMenu = [pscustomobject]@{
    Title = 'Main menu'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Network analyzer'; Type = 'Module'; Section = 'Detection and Analysis'; Path = 'Modules/NetworkAnalyzer.ps1'}
        [pscustomobject]@{Key = '2'; Title = 'Process analyzer'; Type = 'Module'; Section = 'Detection and Analysis'; Path = 'Modules/ProcessAnalyzer.ps1'}
        [pscustomobject]@{Key = '3'; Title = 'Persistence analyzer'; Type = 'Module'; Section = 'Detection and Analysis'; Path = 'Modules/PersistenceAnalyzer.ps1'}
        [pscustomobject]@{Key = '4'; Title = 'Command analyzer'; Type = 'Module'; Section = 'Detection and Analysis'; Path = 'Modules/CommandAnalyzer.ps1'}
        [pscustomobject]@{Key = '5'; Title = 'Event analyzer'; Type = 'Module'; Section = 'Detection and Analysis'; Path = 'Modules/EventAnalyzer.ps1'}
        [pscustomobject]@{Key = '7'; Title = 'RAM analyzer'; Type = 'Module'; Section = 'Detection and Analysis'; Path = 'Modules/RamAnalyzer.ps1'}
        [pscustomobject]@{Key = '8'; Title = 'File analyzer'; Type = 'Module'; Section = 'Detection and Analysis'; Path = 'Modules/FileAnalyzer.ps1'}
        [pscustomobject]@{Key = '10'; Title = "Isolate this device's network connection"; Type = 'Module'; Section = 'Containment, Eradication & Recovery'; Path = 'Modules/Isolate.ps1'}
        [pscustomobject]@{Key = '11'; Title = 'Eradication'; Type = 'Module'; Section = 'Containment, Eradication & Recovery'; Path = 'Modules/Eradication.ps1'}
        [pscustomobject]@{Key = '20'; Title = 'Windows hardening'; Type = 'Module'; Section = 'Post-Incident Activity'; Path = 'Modules/WindowsHardening.ps1'}
    )
}

    # Start the user interface after bootstrap and menu handlers are ready.
        Show-BlueHwkMenu -Menu $MainMenu -IsMainMenu

# Remove only the uniquely named temporary copy created for UAC relaunch, once the elevated menu has closed.
if ($PSCommandPath -and (Split-Path -Leaf $PSCommandPath) -like 'BlueHwk-Elevated-*.ps1') {
    Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
}