function Get-RdpHistory {
    [CmdletBinding()]
    param(
        [int]$MaxEvents = 500
    )

    # Incoming: RDP authentications and session events on this host.
    $EventNames = @{1149 = 'Authenticated'; 21 = 'Logon'; 24 = 'Disconnected'; 25 = 'Reconnected'}
    $Queries = @(
        @{LogName = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id = 1149}
        @{LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = 21, 24, 25}
    )
    $Incoming = foreach ($Query in $Queries) {
        try {$Events = @(Get-WinEvent -FilterHashtable $Query -MaxEvents $MaxEvents -ErrorAction Stop)}
        catch {
            if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {Write-Warning "Could not read '$($Query.LogName)': $($_.Exception.Message)"}
            continue
        }

        foreach ($Event in $Events) {
            $Values = @($Event.Properties | ForEach-Object Value)
            if ($Event.Id -eq 1149) {
                $User = if ($Values[1]) {"$($Values[1])\$($Values[0])"} else {$Values[0]}
            }
            else {$User = $Values[0]}
            $Address = [string]$Values[2]
            # Session events with address LOCAL are console logons, not RDP.
            if (-not $Address -or $Address -eq 'LOCAL') {continue}

            [pscustomobject]@{
                TimeCreated = $Event.TimeCreated
                Event = $EventNames[$Event.Id]
                EventId = $Event.Id
                User = $User
                SourceAddress = $Address
            }
        }
    }

    # Outgoing: Remote Desktop client history for every loaded user hive.
    $LoadedSids = @([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object {$_ -match '^S-1-5-21-[\d-]+$'})
    $Outgoing = foreach ($Sid in $LoadedSids) {
        $Account = try {([Security.Principal.SecurityIdentifier]$Sid).Translate([Security.Principal.NTAccount]).Value} catch {$Sid}
        $ClientKey = "Registry::HKEY_USERS\$Sid\Software\Microsoft\Terminal Server Client"

        $RecentList = Get-ItemProperty -LiteralPath "$ClientKey\Default" -ErrorAction SilentlyContinue
        if ($RecentList) {
            foreach ($Entry in ($RecentList.PSObject.Properties | Where-Object Name -match '^MRU\d+$' | Sort-Object Name)) {
                [pscustomobject]@{User = $Account; Server = $Entry.Value; UsernameHint = $null; Source = 'Recent list'}
            }
        }
        foreach ($Server in @(Get-ChildItem -LiteralPath "$ClientKey\Servers" -ErrorAction SilentlyContinue)) {
            [pscustomobject]@{User = $Account; Server = $Server.PSChildName; UsernameHint = $Server.GetValue('UsernameHint'); Source = 'Saved server'}
        }
    }

    $ProfileSids = @(Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue |
        Where-Object {$_.PSChildName -match '^S-1-5-21-[\d-]+$'} | ForEach-Object PSChildName)
    $NotLoaded = @($ProfileSids | Where-Object {$_ -notin $LoadedSids}).Count
    if ($NotLoaded) {Write-Warning "$NotLoaded user profile(s) are not signed in; their outgoing RDP history is not included."}

    [pscustomobject]@{
        Incoming = @($Incoming | Sort-Object TimeCreated -Descending)
        Outgoing = @($Outgoing)
    }
}
