# ERADICATION MODULE

# Present vendor download tools in a submenu without starting them automatically.
[pscustomobject]@{
    Title = 'Eradication'
    Mode = 'Menu'
    Items = @(
        [pscustomobject]@{Key = '1'; Title = 'Download Sophos HitmanPro'; Type = 'Script'; Section = 'Tools'; Status = 'Ready'; Path = 'Scripts/Get-MalwareRemovalTool.ps1'; Function = 'Get-MalwareRemovalTool'; Parameters = @{Name = 'HitmanPro'}; NoLog = $true}
        [pscustomobject]@{Key = '2'; Title = 'Download Malwarebytes'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-MalwareRemovalTool.ps1'; Function = 'Get-MalwareRemovalTool'; Parameters = @{Name = 'Malwarebytes'}; NoLog = $true}
        [pscustomobject]@{Key = '3'; Title = 'Download Emsisoft Emergency Kit'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-MalwareRemovalTool.ps1'; Function = 'Get-MalwareRemovalTool'; Parameters = @{Name = 'Emsisoft'}; NoLog = $true}
        [pscustomobject]@{Key = '4'; Title = 'Download Trellix Stinger'; Type = 'Script'; Status = 'Ready'; Path = 'Scripts/Get-MalwareRemovalTool.ps1'; Function = 'Get-MalwareRemovalTool'; Parameters = @{Name = 'Stinger'}; NoLog = $true}
    )
}