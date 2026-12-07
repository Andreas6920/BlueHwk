# PERSISTENCE ANALYZER MODULE

# Collect startup items, logon/startup scheduled tasks, and automatic services; VirusTotal applies only to startup file hashes.
$PersistenceResultGroups = @(
    [pscustomobject]@{
        Property = 'StartupItems'
        Title = 'Startup items'
        LogName = 'Startup_items'
        View = 'List'
        HighlightFalseProperty = 'KnownToVT'
        HighlightAboveOneProperties = @('Malicious', 'Suspicious')
    }
    [pscustomobject]@{
        Property = 'ScheduledTasks'
        Title = 'Scheduled tasks (logon or startup trigger)'
        LogName = 'Scheduled_tasks_Logon_Startup'
        DisplayProperties = @('TaskName', 'TaskPath', 'State', 'TriggerTypes', 'RunAsUser', 'Actions')
    }
    [pscustomobject]@{
        Property = 'AutomaticServices'
        Title = 'Automatic services'
        LogName = 'Automatic_services'
        DisplayProperties = @('Name', 'DisplayName', 'DelayedAutoStart', 'State', 'StartName', 'ProcessId', 'PathName')
    }
)

[pscustomobject]@{
    Title = 'Persistence analyzer'
    Mode = 'Menu'
    LogFolder = 'Persistance'
    Items = @(
        [pscustomobject]@{
            Key = '1'
            Title = 'Analyze startup items with VirusTotal'
            Type = 'Script'
            Status = 'Ready'
            Path = 'Scripts/Get-StartUpItems.ps1'
            Function = 'Get-StartUpItems'
            Dependencies = @('Scripts/VirusTotal.ps1')
            Parameters = @{IncludeAdditionalPersistence = $true}
            ResultGroups = $PersistenceResultGroups
        }
        [pscustomobject]@{
            Key = '2'
            Title = 'Analyze startup items without VirusTotal'
            Type = 'Script'
            Status = 'Ready'
            Path = 'Scripts/Get-StartUpItems.ps1'
            Function = 'Get-StartUpItems'
            Parameters = @{SkipVirusTotalLookup = $true; IncludeAdditionalPersistence = $true}
            ResultGroups = $PersistenceResultGroups
        }
    )
}