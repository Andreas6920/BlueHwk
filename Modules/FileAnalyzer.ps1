# FILE ANALYZER MODULE

# Use the unchanged BlueTrace VirusTotal lookup function for a file path or a SHA256 hash.
# The shared launcher prompts for the target and maps it to the function's Path or FileHash parameter.
[pscustomobject]@{
    Title = 'File analyzer'
    Mode = 'Script'
    Status = 'Ready'
    Path = 'Scripts/Start-VirusTotalLookup.ps1'
    Function = 'Start-VirustotalLookup'
    Prompt = 'VirusTotal'
}