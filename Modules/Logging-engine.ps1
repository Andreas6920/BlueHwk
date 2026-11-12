<#
function Invoke-Logging {

## opret base folder på desktop, alternativ c drev
## opret mappe efter Logs_username_dd
## opret eksakte loggingsfil efter åbnede powershellscripts filnavn $scriptName = $MyInvocation.MyCommand.Name

$basePath = [Environment]::GetFolderPath("Desktop")
if (-not $basePath -or -not (Test-Path $basePath)) { $basePath = "C:\" }

# Opret mappe med timestamp og brugernavn
$timestamp = Get-Date -Format "yyyy.MM.dd.HH.mm.ss"
$folderName = "Logs_$($ENV:USERNAME)_$timestamp"
$FilePath = Join-Path -Path $basePath -ChildPath $folderName

# Opret mappen hvis den ikke findes
if (-not (Test-Path $FilePath)) {    New-Item -Path $FilePath -ItemType Directory | Out-Null}}

#>