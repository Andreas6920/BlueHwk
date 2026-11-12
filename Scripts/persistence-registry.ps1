# DFIR-StartupScan.ps1
$OutCsv = "C:\logs.csv"

function Get-FirstExecutableFromCommand {
  param([string]$commandLine)
  if ([string]::IsNullOrWhiteSpace($commandLine)) { return $null }

  if ($commandLine -match '"([^"]+?\.exe)"') { return $matches[1] }
  if ($commandLine -match '([A-Za-z]:\\[^"\r\n]+?\.exe)') { return $matches[1] }
  if ($commandLine -match '(\\\\[^"\r\n]+?\.exe)') { return $matches[1] }
  return $null
}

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
    # Hvis den oprindelige Executable var et WindowsApps alias, så markér at vi løste den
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

$rows = New-Object System.Collections.Generic.List[object]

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

$rows | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8
Write-Host "CSV skrevet til $OutCsv"

Write-Host "`n== Indhold af CSV =="
Get-Content -Path $OutCsv | ForEach-Object { $_ }










<#

## Scheduled tasks
    schtasks /query /fo list /v  >> C:\IR\pers.txt



wevtutil qe Security /q:"*[System[EventID=4624 or EventID=4625]]" /c:50 /f:text > C:\IR\logon.txt

B. Fjern persistence

Tjek og rens disse placeringer, både HKCU og HKLM hvor relevant:

Run, RunOnce, RunServices, RunServicesOnce

Startup mapper i ProgramData og brugerprofilen

Scheduled Tasks, især under mistænkelige mappenavne
    

WMI permanent event consumers, root\subscription

IFEO “Debugger” nøgler

LSA providers, Security Packages og Authentication Packages

Winsock LSP og netsh helper

Browser og app autoupdaters, som kører fra %AppData% eller %LocalAppData%


#>