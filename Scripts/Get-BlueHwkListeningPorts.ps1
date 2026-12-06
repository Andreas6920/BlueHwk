function Get-BlueHwkListeningPorts {
    [CmdletBinding()]
    param()

    $Processes = @{}
    try {
        foreach ($Process in @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) {
            $Processes[[int]$Process.ProcessId] = $Process
        }
    }
    catch {Write-Warning "Process details are unavailable: $($_.Exception.Message)"}

    $Endpoints = @()
    try {
        $Endpoints += @(Get-NetTCPConnection -ErrorAction Stop | Where-Object {$_.State -eq 'Listen'} | ForEach-Object {
            [pscustomobject]@{Protocol = 'TCP'; State = 'Listen'; Endpoint = $_}
        })
    }
    catch {Write-Warning "TCP listening ports are unavailable: $($_.Exception.Message)"}
    try {
        $Endpoints += @(Get-NetUDPEndpoint -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{Protocol = 'UDP'; State = 'Bound'; Endpoint = $_}
        })
    }
    catch {Write-Warning "UDP endpoints are unavailable: $($_.Exception.Message)"}

    foreach ($Entry in $Endpoints) {
        $Endpoint = $Entry.Endpoint
        $Process = $Processes[[int]$Endpoint.OwningProcess]
        [pscustomobject]@{
            Protocol = $Entry.Protocol
            State = $Entry.State
            LocalAddress = $Endpoint.LocalAddress
            LocalPort = $Endpoint.LocalPort
            PID = $Endpoint.OwningProcess
            ProcessName = if ($Process) {$Process.Name} else {$null}
            FilePath = if ($Process) {$Process.ExecutablePath} else {$null}
            CommandLine = if ($Process) {$Process.CommandLine} else {$null}
        }
    }
}