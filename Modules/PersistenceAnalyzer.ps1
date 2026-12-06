# PERSISTENCE ANALYZER MODULE

# Offer the same startup analysis with or without VirusTotal enrichment, reusing one collector script.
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
            View = 'List'
            HighlightFalseProperty = 'KnownToVT'
            HighlightAboveOneProperties = @('Malicious', 'Suspicious')
        }
        [pscustomobject]@{
            Key = '2'
            Title = 'Analyze startup items without VirusTotal'
            Type = 'Script'
            Status = 'Ready'
            Path = 'Scripts/Get-StartUpItems.ps1'
            Function = 'Get-StartUpItems'
            Parameters = @{SkipVirusTotalLookup = $true}
            View = 'List'
        }
    )
}