function Get-RoutingTable {
    [CmdletBinding()]
    param()

    Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop |
        Select-Object DestinationPrefix, NextHop, InterfaceAlias, InterfaceIndex, AddressFamily, RouteMetric, InterfaceMetric, Protocol, State, ValidLifetime
}