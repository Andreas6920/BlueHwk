# PERSISTENCE ANALYZER MODULE

# Run the copied BlueTrace persistence collector without changing its original script contents.
# The collector returns startup findings and can enrich them with VirusTotal data using its existing behavior.
[pscustomobject]@{
    Title = 'Persistence analyzer'
    Mode = 'Script'
    Status = 'Ready'
    Path = 'Scripts/Get-PersistenceItems.ps1'
    Function = 'Get-PersistenceItems'
}