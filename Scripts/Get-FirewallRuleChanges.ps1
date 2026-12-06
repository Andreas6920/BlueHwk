function Get-FirewallRuleChanges {
    [CmdletBinding()]
    param([ValidateRange(1, 10000)][int]$MaxEventsPerLog = 200)

    $RuleIndex = @{}
    $RulesAvailable = $true
    try {
        foreach ($Rule in @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop)) {$RuleIndex[[string]$Rule.Name] = $Rule}
    }
    catch {
        $RulesAvailable = $false
        Write-Warning "Current firewall rule states are unavailable: $($_.Exception.Message)"
    }

    $Sources = @(
        [pscustomobject]@{Log = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; IDs = @(2004, 2071, 2097, 2005, 2073, 2006, 2052)}
        [pscustomobject]@{Log = 'Security'; IDs = @(4946, 4947, 4948)}
    )
    $Results = foreach ($Source in $Sources) {
        try {$Events = @(Get-WinEvent -FilterHashtable @{LogName = $Source.Log; Id = $Source.IDs} -MaxEvents $MaxEventsPerLog -ErrorAction Stop)}
        catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {Write-Warning "No matching firewall changes in '$($Source.Log)'."}
            else {Write-Warning "Could not read '$($Source.Log)': $($_.Exception.Message)"}
            continue
        }

        foreach ($Event in $Events) {
            try {
                $Data = @{}
                foreach ($Node in ([xml]$Event.ToXml()).Event.EventData.Data) {
                    if ($Node.Name) {$Data[[string]$Node.Name] = [string]$Node.'#text'}
                }
                $Action = switch ($Event.Id) {
                    {$_ -in @(2004, 2071, 2097, 4946)} {'Added'}
                    {$_ -in @(2005, 2073, 4947)} {'Modified'}
                    {$_ -in @(2006, 2052, 4948)} {'Deleted'}
                }
                $RuleId = [string]$Data.RuleId
                $CurrentState = if (-not $RulesAvailable) {'Unavailable'} elseif (-not $RuleId) {'Unknown'} elseif (-not $RuleIndex.ContainsKey($RuleId)) {'Not found'} elseif ([string]$RuleIndex[$RuleId].Enabled -eq 'True') {'Enabled'} elseif ([string]$RuleIndex[$RuleId].Enabled -eq 'False') {'Disabled'} else {'Unknown'}
                [pscustomobject]@{
                    TimeCreated = $Event.TimeCreated
                    Action = $Action
                    RuleName = $Data.RuleName
                    Profile = if ($Data.ProfileChanged) {$Data.ProfileChanged} else {$Data.Profiles}
                    CurrentState = $CurrentState
                    EventID = $Event.Id
                    RuleID = $RuleId
                    LogName = $Source.Log
                    RecordID = $Event.RecordId
                    ApplicationPath = $Data.ApplicationPath
                    ModifyingUser = $Data.ModifyingUser
                    ModifyingApplication = $Data.ModifyingApplication
                    EventDirection = $Data.Direction
                    EventRuleAction = $Data.Action
                    LocalPorts = $Data.LocalPorts
                    RemoteAddresses = $Data.RemoteAddresses
                }
            }
            catch {Write-Warning "Could not parse event $($Event.RecordId) in '$($Source.Log)': $($_.Exception.Message)"}
        }
    }
    $Results | Sort-Object TimeCreated -Descending
}