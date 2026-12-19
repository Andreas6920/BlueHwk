[pscustomobject]@{
    Title = 'System Information'
    Mode = 'Menu'
    LogFolder = 'System'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Installed programs'; Section = 'Investigate'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '2'; Title = 'OS & environment details'; Type = 'Script'; Status = 'Planned'}
        [pscustomobject]@{Key = '3'; Title = 'Hotfixes'; Type = 'Script'; Status = 'Planned'}
    )
}