#Requires -Version 5.1
<#
.SYNOPSIS
    Entra sign-in session revocation - 2.0.1 review candidate.
.DESCRIPTION
    Based on Todd Maxey's Azure-User-Token-Revocation-Script.
    Resolves an exact user in an explicit tenant, requests revocation using
    Microsoft Graph v1.0, checks the Boolean response, and polls the user's
    session-validity timestamp. Never equates sign-in activity with revocation.
    Run in a fresh PowerShell process. Microsoft.Graph.Authentication is required.
    The operator must retype the exact resolved object GUID even when the
    built-in PowerShell confirmation prompt is suppressed. WhatIf does not
    prompt for the GUID and cannot submit a POST.
    No modules are installed, execution policy changed, or passwords reset.
    A confirmed request and changed timestamp do NOT prove incident containment.
.PARAMETER TenantId
    Tenant GUID. If omitted, the operator is prompted.
.PARAMETER Target
    Exact UPN or object ID; multiple explicit targets are supported. If omitted,
    the operator is prompted repeatedly until a blank input.
.PARAMETER IncludeAuditContext
    Also retrieve recent sign-in and directory audit context. Requires
    AuditLog.Read.All and appropriate licensing/roles. Context is not proof.
.PARAMETER VerifySeconds
    Time budget for polling after Graph accepts. Zero performs one read.
    Individual SDK HTTP calls may exceed the polling budget.
.PARAMETER PollSeconds
    Poll interval in seconds.
.EXAMPLE
    .\Revoke_User_Tokens.ps1 -TenantId <tenant-guid> -Target user@contoso.com -WhatIf
.EXAMPLE
    .\Revoke_User_Tokens.ps1 -TenantId <tenant-guid> -Target user@contoso.com -IncludeAuditContext
.NOTES
    Review candidate; validate in a dedicated test tenant before production use.
    Global cloud endpoint only. Exit 0 = each result verified or WhatIf preview;
    exit 1 = one or more unresolved/failed/skipped results or startup error.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [guid]$TenantId = [guid]::Empty,
    [string[]]$Target,
    [switch]$IncludeAuditContext,
    [ValidateRange(0, 900)][int]$VerifySeconds = 180,
    [ValidateRange(1, 60)][int]$PollSeconds = 10
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$graph = 'https://graph.microsoft.com/v1.0'
$ownerCmdlet = $PSCmdlet

function Get-Field {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $null
}

function Convert-Time {
    param($Value)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
    if ($Value -is [datetimeoffset]) { return $Value.ToUniversalTime() }
    if ($Value -is [datetime]) { return ([datetimeoffset]$Value).ToUniversalTime() }
    $parsed = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse([string]$Value,
            [System.Globalization.CultureInfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
        return $parsed.ToUniversalTime()
    }
    return $null
}

function Assert-Context {
    param([string[]]$RequiredScopes)
    $ctx = Get-MgContext
    if ($null -eq $ctx -or [string]$ctx.TenantId -ne [string]$TenantId -or
        [string]$ctx.AuthType -ne 'Delegated' -or [string]$ctx.Environment -ne 'Global' -or
        [string]$ctx.ContextScope -ne 'Process' -or
        [string]$ctx.Account -ne $connectedAccount) {
        throw 'Graph authentication context changed or does not match the selected tenant/account/cloud.'
    }
    foreach ($scope in $RequiredScopes) {
        if ($ctx.Scopes -notcontains $scope) { throw "Missing requested Graph scope: $scope" }
    }
}

function Read-GraphUser {
    param([string]$IdOrUpn)
    Assert-Context -RequiredScopes @('User.Read.All')
    $encoded = [uri]::EscapeDataString($IdOrUpn)
    $uri = $graph + '/users/' + $encoded + '?$select=id,userPrincipalName,displayName,userType,creationType,signInSessionsValidFromDateTime,lastPasswordChangeDateTime'
    Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType Hashtable -ErrorAction Stop
}

function Show-Context {
    param([string]$Id, [string]$Phase, [datetimeoffset]$Since)
    # These queries provide context only. Their failure cannot turn a successful
    # or unsuccessful revocation into a different status.
    if (-not $IncludeAuditContext) { return }
    try {
        Assert-Context -RequiredScopes @('AuditLog.Read.All')
        $filter = [uri]::EscapeDataString("userId eq '$Id'")
        $uri = $graph + '/auditLogs/signIns?$filter=' + $filter + '&$top=1'
        $log = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType Hashtable -ErrorAction Stop
        $values = @(Get-Field $log 'value')
        Write-Host "Latest sign-in ($Phase), context only:"
        if ($values.Count -eq 0 -or $null -eq $values[0]) { Write-Host '  None returned.' }
        else {
            foreach ($row in $values) {
                Write-Host ("  {0} | App: {1} | Result: {2}" -f
                    (Get-Field $row 'createdDateTime'), (Get-Field $row 'appDisplayName'),
                    (Get-Field (Get-Field $row 'status') 'errorCode'))
            }
        }
    } catch { Write-Warning "Sign-in context unavailable ($Phase): $($_.Exception.Message)" }
    if ($Phase -eq 'After') {
        try {
            Assert-Context -RequiredScopes @('AuditLog.Read.All')
            $time = $Since.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
            $filter = [uri]::EscapeDataString("activityDateTime ge $time and targetResources/any(t:t/id eq '$Id')")
            $uri = $graph + '/auditLogs/directoryAudits?$filter=' + $filter + '&$top=10'
            $log = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType Hashtable -ErrorAction Stop
            Write-Host 'Recent directory audit records for target (up to 10; context only):'
            foreach ($row in @(Get-Field $log 'value')) {
                if ($null -ne $row) {
                    Write-Host ("  {0} | {1} | {2}" -f (Get-Field $row 'activityDateTime'),
                        (Get-Field $row 'activityDisplayName'), (Get-Field $row 'result'))
                }
            }
        } catch { Write-Warning "Directory audit context unavailable: $($_.Exception.Message)" }
    }
}

function Invoke-TargetRevocation {
    param([string]$Identity)
    $result = [pscustomobject][ordered]@{
        TenantId = [string]$TenantId
        Input = $Identity
        UserId = $null
        UserPrincipalName = $null
        PriorValidFromUtc = $null
        RequestUtc = $null
        GraphAccepted = $null
        ObservedValidFromUtc = $null
        Status = 'NotAttempted'
        Detail = $null
    }

    try {
        $identity = $Identity.Trim()
        if ([string]::IsNullOrWhiteSpace($identity)) { throw 'Empty target.' }
        $user = Read-GraphUser $identity
        $id = [guid]::Empty
        if (-not [guid]::TryParse([string](Get-Field $user 'id'), [ref]$id) -or $id -eq [guid]::Empty) {
            throw 'Graph did not return a valid object ID.'
        }
        $upn = [string](Get-Field $user 'userPrincipalName')
        $submittedGuid = [guid]::Empty
        if ([guid]::TryParse($identity, [ref]$submittedGuid)) {
            if ($submittedGuid -ne $id) { throw 'Resolved ID differs from the requested ID.' }
        } elseif ([string]::IsNullOrWhiteSpace($upn) -or $upn -ne $identity) {
            throw 'Resolved UPN differs from the requested exact UPN.'
        }
        $result.UserId = [string]$id
        $result.UserPrincipalName = $upn
        $result.PriorValidFromUtc = Convert-Time (Get-Field $user 'signInSessionsValidFromDateTime')
        $type = [string](Get-Field $user 'userType')
        $creation = [string](Get-Field $user 'creationType')
        Write-Host ("Tenant: {0} | User: {1} | Object ID: {2} | Type: {3}" -f $TenantId, $upn, $id, $type)
        Write-Host ("Display name: {0}" -f (Get-Field $user 'displayName'))
        Write-Host ("Password last changed: {0}" -f (Get-Field $user 'lastPasswordChangeDateTime'))
        if ($type -ne 'Member' -or $creation -eq 'Invitation') {
            throw 'Guest/external or unidentified user type. Revocation must be handled in the home tenant.'
        }
        Show-Context -Id $result.UserId -Phase Before -Since ([datetimeoffset]::UtcNow)
        if (-not $ownerCmdlet.ShouldProcess("$upn [$id] in tenant $TenantId", 'Revoke Microsoft Entra sign-in sessions')) {
            if ($WhatIfPreference) { $result.Status = 'Preview'; $result.Detail = 'No POST sent.' }
            else { $result.Status = 'Skipped'; $result.Detail = 'Operator declined; no POST sent.' }
            return $result
        }
        # Independent identity gate: -Confirm:$false, Yes to All, and changes
        # to $ConfirmPreference cannot waive this deliberate target confirmation.
        $typedId = Read-Host "Retype the exact object ID $($result.UserId) to revoke sessions (blank to skip)"
        if ([string]$typedId -ne $result.UserId) {
            $result.Status = 'Skipped'
            $result.Detail = 'Exact object ID was not entered; no POST sent.'
            return $result
        }
        # Refresh the baseline after confirmation/context queries; use immutable ID
        # for all writes and ensure account classification did not change.
        $baseline = Read-GraphUser $result.UserId
        if ([string](Get-Field $baseline 'id') -ne $result.UserId -or
            [string](Get-Field $baseline 'userPrincipalName') -ne $upn -or
            [string](Get-Field $baseline 'userType') -ne 'Member' -or
            [string](Get-Field $baseline 'creationType') -eq 'Invitation') {
            throw 'Resolved user changed after confirmation. No POST sent.'
        }
        $result.PriorValidFromUtc = Convert-Time (Get-Field $baseline 'signInSessionsValidFromDateTime')
        Assert-Context -RequiredScopes @('User.Read.All', 'User.RevokeSessions.All')
    } catch {
        $result.Detail = $_.Exception.Message
        return $result
    }

    # An exception after dispatch can mean the server processed the request but
    # the response was lost. Never retry a POST ourselves or assume failure.
    $result.RequestUtc = [datetimeoffset]::UtcNow
    try {
        $response = Invoke-MgGraphRequest -Method POST -Uri "$graph/users/$($result.UserId)/revokeSignInSessions" -OutputType Hashtable -ErrorAction Stop
        # Read the value directly so a single-element array cannot be
        # silently unwrapped into a scalar Boolean by the PowerShell pipeline.
        $accepted = $null
        if ($response -is [System.Collections.IDictionary]) { $accepted = $response['value'] }
        if ($accepted -isnot [bool]) {
            $result.Status = 'RequestUnconfirmed'
            $result.Detail = 'Graph did not return the expected Boolean response. Verify independently; do not blindly retry.'
            return $result
        }
        $result.GraphAccepted = $accepted
        if (-not $accepted) {
            $result.Status = 'GraphRejected'
            $result.Detail = 'Graph returned Boolean false. Revocation is not confirmed.'
            return $result
        }
    } catch {
        $result.Status = 'RequestUnconfirmed'
        $result.Detail = "POST error; outcome not confirmed: $($_.Exception.Message)"
        return $result
    }

    $result.Status = 'AcceptedUnverified'
    $result.Detail = 'Graph accepted the request; timestamp advancement has not been verified.'
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    do {
        try {
            $updated = Read-GraphUser $result.UserId
            if ([string](Get-Field $updated 'id') -ne $result.UserId) {
                throw 'Verification returned a different object ID.'
            }
            $candidate = Convert-Time (Get-Field $updated 'signInSessionsValidFromDateTime')
            $result.ObservedValidFromUtc = $candidate
            # Strict advancement relative to the baseline AND proximity to this
            # request. Two-minute tolerance allows modest local/server clock skew.
            # Concurrent requests can also advance the timestamp; correlation
            # alone never proves this POST was the sole cause.
            if ($null -ne $candidate -and $null -ne $result.PriorValidFromUtc -and
                $candidate -gt $result.PriorValidFromUtc -and
                $candidate -ge $result.RequestUtc.AddMinutes(-2) -and
                $candidate -le [datetimeoffset]::UtcNow.AddMinutes(2)) {
                $result.Status = 'AcceptedTimestampAdvanced'
                $result.Detail = 'Graph returned true; target session-validity timestamp advanced. Propagation and containment remain separate.'
                break
            }
            if ($null -eq $result.PriorValidFromUtc) {
                $result.Detail = 'Graph accepted; usable pre-request timestamp was unavailable, so advancement cannot be established.'
                break
            }
            $result.Detail = 'Graph accepted; no qualifying timestamp advance observed yet.'
        } catch {
            $result.Detail = "Graph accepted; verification read failed: $($_.Exception.Message)"
        }
        $remaining = $VerifySeconds - $watch.Elapsed.TotalSeconds
        if ($remaining -le 0) { break }
        Start-Sleep -Milliseconds ([int][math]::Ceiling(1000 * [math]::Min($PollSeconds, $remaining)))
    } while ($watch.Elapsed.TotalSeconds -lt $VerifySeconds)

    Show-Context -Id $result.UserId -Phase After -Since $result.RequestUtc
    Write-Warning 'Revocation does not reset passwords, disable accounts, revoke every existing access token, or terminate application-owned sessions. Follow the incident response procedure.'
    return $result
}

$connectedByScript = $false
$failure = $false
$count = 0
try {
    if ($TenantId -eq [guid]::Empty) {
        $entered = Read-Host 'Enter the Microsoft Entra tenant GUID'
        if (-not [guid]::TryParse($entered, [ref]$TenantId) -or $TenantId -eq [guid]::Empty) {
            throw 'A valid, nonempty tenant GUID is required.'
        }
    }
    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
        throw 'Microsoft.Graph.Authentication is required. Install it from an approved source; this script does not install modules.'
    }
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    if ($null -ne (Get-MgContext)) {
        throw 'An existing Graph context is active. Launch a fresh PowerShell process to avoid changing another session.'
    }
    $scopes = @('User.Read.All')
    if (-not $WhatIfPreference) { $scopes += 'User.RevokeSessions.All' }
    if ($IncludeAuditContext) { $scopes += 'AuditLog.Read.All' }

    Connect-MgGraph -TenantId ([string]$TenantId) -Environment Global -ContextScope Process -Scopes $scopes -NoWelcome -ErrorAction Stop | Out-Null
    $connectedByScript = $true
    $context = Get-MgContext
    $connectedAccount = [string]$context.Account
    if ([string]::IsNullOrWhiteSpace($connectedAccount)) { throw 'Graph did not return an operator account.' }
    Assert-Context -RequiredScopes $scopes
    Write-Host "Signed in as $connectedAccount in tenant $TenantId (Global cloud)."

    if ($PSBoundParameters.ContainsKey('Target')) {
        foreach ($entry in $Target) {
            $result = Invoke-TargetRevocation -Identity $entry
            $count++
            if ($result.Status -notin @('AcceptedTimestampAdvanced', 'Preview')) { $failure = $true }
            Write-Host ("[{0}] {1}" -f $result.Status, $result.Detail)
            Write-Output $result
        }
        if ($count -eq 0) { throw 'No explicit targets supplied.' }
    } else {
        while ($true) {
            $entry = Read-Host 'Enter exact user UPN/object ID (blank to finish)'
            if ([string]::IsNullOrWhiteSpace($entry)) { break }
            $result = Invoke-TargetRevocation -Identity $entry
            $count++
            if ($result.Status -notin @('AcceptedTimestampAdvanced', 'Preview')) { $failure = $true }
            Write-Host ("[{0}] {1}" -f $result.Status, $result.Detail)
            Write-Output $result
        }
        if ($count -eq 0) { $failure = $true; Write-Warning 'No users processed.' }
    }
} catch {
    $failure = $true
    Write-Warning "Startup/workflow stopped: $($_.Exception.Message)"
} finally {
    if ($connectedByScript) {
        try { Disconnect-MgGraph -ErrorAction Stop | Out-Null }
        catch { $failure = $true; Write-Warning "Graph disconnect failed: $($_.Exception.Message)" }
    }
}
if ($failure) { exit 1 }
exit 0
