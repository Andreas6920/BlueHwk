# REGISTRY STARTUP PERSISTENCE SCAN

# Export the scan results to a CSV file at this location for later review.
$OutCsv = "C:\logs.csv"

# Extract the first executable path from a Run-key command line, supporting quoted paths and common path formats.
function Get-FirstExecutableFromCommand {
  param([string]$commandLine)
  if ([string]::IsNullOrWhiteSpace($commandLine)) { return $null }

  if ($commandLine -match '"([^"]+?\.exe)"') { return $matches[1] }
  if ($commandLine -match '([A-Za-z]:\\[^"\r\n]+?\.exe)') { return $matches[1] }
  if ($commandLine -match '(\\\\[^"\r\n]+?\.exe)') { return $matches[1] }
  return $null
}

# Resolve and hash an executable when possible, while recording a short note for missing files and access errors.
function Get-Sha256WithNotes {
  param([string]$ExecutablePath)

  $result = [pscustomobject]@{
    Hash = ""
    Note = ""
  }

  if ([string]::IsNullOrWhiteSpace($ExecutablePath)) {
    $result.Note = "NoExecutable"
    return $result
  }

  $resolved = Resolve-ExecutablePath -Path $ExecutablePath

  if (-not $resolved -or -not (Test-Path -LiteralPath $resolved)) {
    $result.Note = if ($result.Note) { $result.Note } else { "FileNotFound" }
    return $result
  }

  try {
    $fi = Get-Item -LiteralPath $resolved -ErrorAction Stop
    if ($fi.PSIsContainer) {
      $result.Note = "IsDirectory"
      return $result
    }
  } catch {
    $result.Note = "AccessDeniedOnItem"
    return $result
  }

  try {
    $hashObj = Get-FileHash -LiteralPath $resolved -Algorithm SHA256 -ErrorAction Stop
    $result.Hash = $hashObj.Hash
    # Mark when a WindowsApps alias was resolved to a different executable path before hashing.
    if ($ExecutablePath -match '\\WindowsApps\\' -and $resolved -notlike "*\WindowsApps\*") {
      $result.Note = "HashResolvedFromAlias"
    }
    return $result
  } catch {
    $msg = $_.Exception.Message
    if ($msg -match '(denied|adgang|access)') { $result.Note = "AccessDeniedOnHash" }
    else { $result.Note = "HashError" }
    return $result
  }
}

# Registry locations commonly used to start applications automatically for the current user or the whole machine.
$paths = @(
  "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
  "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
  "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
  "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
  "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunServices",
  "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
  "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
  "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
)

# Collect one structured result row per registry value, including explicit rows for missing or unreadable keys.
$rows = New-Object System.Collections.Generic.List[object]

# Scan each configured location independently so one inaccessible key does not prevent the remaining checks.
foreach ($path in $paths) {
  if (-not (Test-Path $path)) {
    $rows.Add([pscustomobject]@{
      Path        = $path
      Name        = ""
      Data        = ""
      Executable  = ""
      Hash        = ""
      Note        = "KeyNotFound"
    }) | Out-Null
    continue
  }

  try {
    $key = Get-Item $path -ErrorAction Stop
    $props = Get-ItemProperty $path -ErrorAction Stop
    $valueNames = $key.GetValueNames() | Where-Object { $_ -ne '(Default)' }

    if (-not $valueNames) {
      $rows.Add([pscustomobject]@{
        Path        = $path
        Name        = ""
        Data        = ""
        Executable  = ""
        Hash        = ""
        Note        = "NoValues"
      }) | Out-Null
      continue
    }

    # Preserve the registry value name and full command line alongside the extracted path and hash result.
    foreach ($name in $valueNames) {
      $data = [string]$props.$name
      $exe  = Get-FirstExecutableFromCommand -commandLine $data
      $h    = Get-Sha256WithNotes -ExecutablePath $exe

      $rows.Add([pscustomobject]@{
        Path        = $path
        Name        = $name
        Data        = $data
        Executable  = $exe
        Hash        = $h.Hash
        Note        = $h.Note
      }) | Out-Null
    }
  } catch {
    $rows.Add([pscustomobject]@{
      Path        = $path
      Name        = ""
      Data        = ""
      Executable  = ""
      Hash        = ""
      Note        = "ReadError: $($_.Exception.Message)"
    }) | Out-Null
  }
}

# Write the collected findings to disk, then display the exported data in the console for an immediate review.
$rows | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8
Write-Host "CSV skrevet til $OutCsv"

Write-Host "`n== Indhold af CSV =="
Get-Content -Path $OutCsv | ForEach-Object { $_ }










<#

## Scheduled task and authentication-log collection ideas for a later version
    schtasks /query /fo list /v  >> C:\IR\pers.txt



wevtutil qe Security /q:"*[System[EventID=4624 or EventID=4625]]" /c:50 /f:text > C:\IR\logon.txt

## Persistence locations to consider for future detection coverage

Review these locations for persistence, checking both HKCU and HKLM where relevant:

Run, RunOnce, RunServices, RunServicesOnce

Startup folders in ProgramData and the user profile

Scheduled Tasks, especially tasks under suspicious folder names
    

WMI permanent event consumers, root\subscription

IFEO “Debugger” nøgler

LSA providers, Security Packages og Authentication Packages

Winsock LSP og netsh helper

Browser og app autoupdaters, som kører fra %AppData% eller %LocalAppData%


#>