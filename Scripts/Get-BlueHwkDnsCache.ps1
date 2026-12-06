function Get-BlueHwkDnsCache {
    [CmdletBinding()]
    param()

    $Records = @(Get-DnsClientCache -ErrorAction Stop)
    foreach ($Record in $Records) {
        [pscustomobject]@{
            Entry = $Record.Entry
            RecordName = $Record.Name
            RecordType = $Record.Type
            Data = @($Record.Data) -join ', '
            TTLSeconds = $Record.TimeToLive
            Status = $Record.Status
        }
    }
}