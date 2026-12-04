# ERADICATION MODULE

# Present eradication as a submenu so future removal and cleanup tools can be added independently.
[pscustomobject]@{
    Title = 'Eradication'
    Mode = 'Menu'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Download malware removal tool'; Type = 'Script'; Status = 'Planned'}
    )
}