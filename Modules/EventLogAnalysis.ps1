[pscustomobject]@{
    Title = 'Event Log Analysis'
    Mode = 'Menu'
    LogFolder = 'Event'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Export event logs'; Section = 'Investigate'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '2'; Title = 'Logon events'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '3'; Title = 'Account changes'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '4'; Title = 'Process execution'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '5'; Title = 'Object access'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '10'; Title = 'Hayabusa'; Section = 'Tools'; Type = 'Script'; Status = 'Planned'}
    )
}