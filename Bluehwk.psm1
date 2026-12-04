# COMPATIBILITY ENTRYPOINT

# Importing this module defines a command only; it does not download files or start the interactive menu.
# Call Start-BlueHwk explicitly when using the module-based entrypoint.
function Start-BlueHwk {
    [CmdletBinding()]
    param ()

    # Download the same lightweight entry script used by the direct irm | iex command.
    $ScriptUrl = 'https://raw.githubusercontent.com/Andreas6920/BlueHwk/main/BlueHwk.ps1'
    $ScriptCode = Invoke-RestMethod -Uri $ScriptUrl -ErrorAction Stop
    & ([scriptblock]::Create([string]$ScriptCode))
}

# Export only the explicit launcher command from this compatibility module.
Export-ModuleMember -Function Start-BlueHwk
