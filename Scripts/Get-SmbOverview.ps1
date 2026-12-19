function Get-SmbOverview {
    [CmdletBinding()]
    param()

    $Shares = try {
        @(Get-SmbShare -ErrorAction Stop | Select-Object Name, Path, Description, ShareType, CurrentUsers, Special)
    }
    catch {Write-Warning "SMB shares could not be collected: $($_.Exception.Message)"; @()}

    # Inbound: other computers connected to shares on this host.
    $Sessions = try {
        @(Get-SmbSession -ErrorAction Stop | Select-Object ClientComputerName, ClientUserName, NumOpens, SecondsExists, SecondsIdle, Dialect)
    }
    catch {Write-Warning "SMB sessions could not be collected: $($_.Exception.Message)"; @()}

    # Outbound: shares this host is connected to. Only the current logon session is visible.
    $Connections = try {
        @(Get-SmbConnection -ErrorAction Stop | Select-Object ServerName, ShareName, UserName, Credential, NumOpens, Dialect)
    }
    catch {Write-Warning "SMB connections could not be collected: $($_.Exception.Message)"; @()}

    [pscustomobject]@{
        Shares = $Shares
        Sessions = $Sessions
        Connections = $Connections
    }
}
