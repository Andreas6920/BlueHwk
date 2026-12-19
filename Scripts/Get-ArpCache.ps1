function Get-ArpCache {
    [CmdletBinding()]
    param()

    # Skip unresolved entries and multicast/broadcast addresses; they carry no host information.
    $Neighbors = @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
        [string]$_.State -ne 'Unreachable' -and $_.IPAddress -notmatch '^(22[4-9]|23\d|255)\.'
    })

    foreach ($Neighbor in ($Neighbors | Sort-Object InterfaceAlias, {[version]$_.IPAddress})) {
        [pscustomobject]@{
            Interface = $Neighbor.InterfaceAlias
            IPAddress = $Neighbor.IPAddress
            MACAddress = $Neighbor.LinkLayerAddress
            State = [string]$Neighbor.State
        }
    }
}
