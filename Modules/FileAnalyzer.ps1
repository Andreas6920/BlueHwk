# FILE ANALYZER MODULE

# Use the shared VirusTotal function library for file, IP-address, or domain reputation lookups.
# The launcher prompts for a file path and passes it to Start-VirusTotalLookup.
[pscustomobject]@{
    Title = 'File analyzer'
    Mode = 'Script'
    LogFolder = 'File'
    Status = 'Ready'
    Path = 'Scripts/VirusTotal.ps1'
    Function = 'Start-VirusTotalLookup'
    Prompt = 'VirusTotal'
}