# PROCESS ANALYZER MODULE

# Keep process collection local and make the external Sysinternals tool an explicit separate choice.
[pscustomobject]@{
    Title = 'Process analyzer'
    Mode = 'Menu'
    LogFolder = 'Process'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Analyze all running processes'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-ProcessAnalysis.ps1'; Function = 'Get-ProcessAnalysis'; View = 'List'}
        [pscustomobject]@{Key = '2'; Title = 'Show processes with indicators'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-ProcessAnalysis.ps1'; Function = 'Get-ProcessAnalysis'; Parameters = @{SuspiciousOnly = $true}; View = 'List'}
        [pscustomobject]@{Key = '3'; Title = 'Download and open Process Explorer'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Start-ProcessExplorer.ps1'; Function = 'Start-ProcessExplorer'}
    )
}