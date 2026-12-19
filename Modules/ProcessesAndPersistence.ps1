# PROCESSES & PERSISTENCE MODULE

# Collect startup items, logon/startup scheduled tasks, and automatic services; VirusTotal applies only to startup file hashes.
$UseVirusTotal = -not [string]::IsNullOrWhiteSpace($env:VT_LOOKUP) -or -not [string]::IsNullOrWhiteSpace($env:VIRUSTOTAL_API_KEY)
$PersistenceResultGroups = @{
    StartupItems = [pscustomobject]@{
        Property = 'StartupItems'
        Title = 'Startup items'
        LogName = 'Startup_items'
        View = 'List'
        HighlightFalseProperty = 'KnownToVT'
        HighlightAboveOneProperties = @('Malicious', 'Suspicious')
    }
    ScheduledTasks = [pscustomobject]@{
        Property = 'ScheduledTasks'
        Title = 'Scheduled tasks (logon or startup trigger)'
        LogName = 'Scheduled_tasks_Logon_Startup'
        DisplayProperties = @('TaskName', 'TaskPath', 'State', 'TriggerTypes', 'RunAsUser', 'Actions')
    }
    AutomaticServices = [pscustomobject]@{
        Property = 'AutomaticServices'
        Title = 'Automatic services'
        LogName = 'Automatic_services'
        DisplayProperties = @('Name', 'DisplayName', 'DelayedAutoStart', 'State', 'StartName', 'ProcessId', 'PathName')
    }
}

[pscustomobject]@{
    Title = 'Processes & Persistence'
    Mode = 'Menu'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Running processes'; Type = 'Script'; Section = 'Investigate'; Status = 'Ready'; Path = 'Scripts/Get-ProcessAnalysis.ps1'; Function = 'Get-ProcessAnalysis'; LogFolder = 'Process'}
        [pscustomobject]@{Key = '2'; Title = 'Processes with indicators'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-ProcessAnalysis.ps1'; Function = 'Get-ProcessAnalysis'; Parameters = @{SuspiciousOnly = $true}; View = 'List'; LogFolder = 'Process'}
        [pscustomobject]@{Key = '3'; Title = 'RAM dump'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '4'; Title = 'Scheduled tasks'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-StartUpItems.ps1'; Function = 'Get-StartUpItems'; Parameters = @{Group = 'ScheduledTasks'}; ResultGroups = @($PersistenceResultGroups.ScheduledTasks); LogFolder = 'Persistence'}
        [pscustomobject]@{Key = '5'; Title = 'Services'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-StartUpItems.ps1'; Function = 'Get-StartUpItems'; Parameters = @{Group = 'AutomaticServices'}; ResultGroups = @($PersistenceResultGroups.AutomaticServices); LogFolder = 'Persistence'}
        [pscustomobject]@{
            Key = '6'; Title = 'Startup items'; Type = 'Script'; Status = 'Ready'
            Path = 'Scripts/Get-StartUpItems.ps1'; Function = 'Get-StartUpItems'
            Dependencies = @('Scripts/VirusTotal.ps1') | Where-Object {$UseVirusTotal}
            Parameters = @{Group = 'StartupItems'; SkipVirusTotalLookup = -not $UseVirusTotal}
            ResultGroups = @($PersistenceResultGroups.StartupItems); LogFolder = 'Persistence'
        }
        [pscustomobject]@{
            Key = '7'; Title = 'Defender exclusions and status'; Type = 'Script'; Status = 'Ready'
            Path = 'Scripts/Get-DefenderOverview.ps1'; Function = 'Get-DefenderOverview'
            LogFolder = 'Defender'
            ResultGroups = @(
                [pscustomobject]@{Property = 'Status'; Title = 'Defender status'; LogName = 'Defender_status'; View = 'List'}
                [pscustomobject]@{Property = 'Exclusions'; Title = 'Visible Defender exclusions'; LogName = 'Defender_exclusions'}
            )
        }
        [pscustomobject]@{Key = '10'; Title = 'Process Explorer'; Type = 'Script'; Section = 'Tools'; Status = 'Ready'; Path = 'Scripts/Start-ProcessExplorer.ps1'; Function = 'Start-ProcessExplorer'; NoLog = $true}
        [pscustomobject]@{Key = '11'; Title = 'Autoruns'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-Autoruns.ps1'; Function = 'Start-Autoruns'; NoLog = $true}
        [pscustomobject]@{Key = '12'; Title = 'HollowsHunter'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '13'; Title = 'VirusTotal file lookup'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/VirusTotal.ps1'; Function = 'Start-VirusTotalLookup'; Prompt = 'VirusTotal'; LogFolder = 'File'}
    )
}