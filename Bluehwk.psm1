# Check if Admin

# Check if installed



# Menu
$logo = 
"

░████████   ░██                       ░██     ░██                   ░██       
░██    ░██  ░██                       ░██     ░██                   ░██       
░██    ░██  ░██ ░██    ░██  ░███████  ░██     ░██ ░██    ░██    ░██ ░██    ░██
░████████   ░██ ░██    ░██ ░██    ░██ ░██████████ ░██    ░██    ░██ ░██   ░██ 
░██     ░██ ░██ ░██    ░██ ░█████████ ░██     ░██  ░██  ░████  ░██  ░███████  
░██     ░██ ░██ ░██   ░███ ░██        ░██     ░██   ░██░██ ░██░██   ░██   ░██ 
░█████████  ░██  ░█████░██  ░███████  ░██     ░██    ░███   ░███    ░██    ░██              
                                                                     
Version 0.1
Creator: Andreas6920 | https://github.com/Andreas6920/
"

$LogLocationFolder = Join-Path -Path ([Environment]::GetFolderPath("Desktop")) -ChildPath ("BlueHawk_Logs_" + (Get-Date -Format "yyyy_MM_dd"))
Function Get-LogDate { return (Get-Date -f "[yyyy/MM/dd HH:mm:ss]") }

Write-host $logo -ForegroundColor Cyan


do {
    Write-Host "`tDetection and Analysis" -f Cyan;
    Write-Host "`t[1] `tNetwork analyzer"
    Write-Host "`t[2] `tProcess analyzer"
    Write-Host "`t[3] `tPersistence analyzer"
    Write-Host "`t[4] `tCommand analyzer"
    Write-Host "`t[5] `tEvent analyzer"
    Write-Host "`t[6] `tUser and group analyzer"
    Write-Host "`t[7] `tRAM analyzer"
    Write-Host "`t[8] `tFile analyzer"
    "";
    Write-Host "`tContainment, Eradication & Recovery" -f Cyan;
    Write-Host "`t[9] `tIsolate this device's network connection'"
    Write-Host "`t[10] `tDownload Malware Removal Tool"
    "";
    Write-Host "`tPost-Incident Activity" -f Cyan;
    Write-Host "`t[11] `tEradication, Windows hardening"
    Write-Host "`t[12] `tEradication, Windows Defender hardening"
    "";
    Write-Host "`n`t[0] `tExit"
    Write-Host ""; Write-Host "";
    Write-Host "`tOption: " -f Yellow -nonewline; ;
    $option = Read-Host
    Switch ($option) { 
        0 {exit}
        1 {}
        2 {}
        3 {}
        4 {}
        Default {}}
}
while ($option -ne 5 )
