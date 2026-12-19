[pscustomobject]@{
    Title = 'User & Account Information'
    Mode = 'Menu'
    LogFolder = 'User'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Current user'; Section = 'Investigate'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '2'; Title = 'User accounts & groups'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '3'; Title = 'Logon sessions'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '4'; Title = 'Admin accounts'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '5'; Title = 'PowerShell history'; Type = 'Script'; Status = 'Planned'}
    )
}