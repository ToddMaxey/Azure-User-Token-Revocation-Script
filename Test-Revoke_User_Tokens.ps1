#Requires -Version 5.1
<#
Offline entry-point regression tests. Creates an isolated mock Graph SDK module,
then starts a fresh PowerShell process per scenario. No actual Graph connection
or token revocation. Run only with the trusted review candidate beside this file.
#>
[CmdletBinding()]
param([string]$Candidate = (Join-Path $PSScriptRoot 'Revoke_User_Tokens.ps1'))
$ErrorActionPreference = 'Stop'
$Candidate = (Resolve-Path -LiteralPath $Candidate).Path
$exe = (Get-Process -Id $PID).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('revocation-offline-' + [guid]::NewGuid())
$module = Join-Path (Join-Path $root 'modules') 'Microsoft.Graph.Authentication'
$null = New-Item -ItemType Directory -Path $module -Force
$originalPath = $env:PSModulePath
$originalScenario = $env:REVOCATION_TEST_SCENARIO
$originalTrace = $env:REVOCATION_TEST_TRACE

$mock = @'
$script:ctx = $null
$script:reads = 0
$script:posts = 0
$script:contextReads = 0
$script:scenario = $env:REVOCATION_TEST_SCENARIO
$script:id = '22222222-2222-2222-2222-222222222222'
$script:upn = 'test@example.invalid'
$script:baseline = [datetimeoffset]::UtcNow.AddDays(-2).ToString('o')
function Trace([string]$Text) { Add-Content -LiteralPath $env:REVOCATION_TEST_TRACE -Value $Text }
function Get-MgContext {
    $script:contextReads++
    if ($script:scenario -eq 'existing' -and $null -eq $script:ctx) { return @{ TenantId = 'already-active' } }
    if ($script:scenario -eq 'contextDrift' -and $script:contextReads -ge 5 -and $null -ne $script:ctx) {
        $script:ctx.TenantId = '33333333-3333-3333-3333-333333333333'
    }
    return $script:ctx
}
function Connect-MgGraph {
    [CmdletBinding()] param([string]$TenantId,[string]$Environment,[string]$ContextScope,[string[]]$Scopes,[switch]$NoWelcome)
    Trace ('CONNECT ' + ($Scopes -join ','))
    if ($script:scenario -eq 'connectError') { throw 'Simulated authentication error' }
    if ($script:scenario -eq 'wrongTenant') { $TenantId = '33333333-3333-3333-3333-333333333333' }
    if ($script:scenario -eq 'missingScope') { $Scopes = @('User.Read.All') }
    $script:ctx = [pscustomobject]@{
        TenantId = $TenantId; Environment = $Environment; ContextScope = $ContextScope
        AuthType = 'Delegated'; Account = 'operator@example.invalid'; Scopes = $Scopes
    }
}
function Disconnect-MgGraph {
    [CmdletBinding()] param()
    Trace 'DISCONNECT'
    $script:ctx = $null
}
function Invoke-MgGraphRequest {
    [CmdletBinding()] param([string]$Method,[string]$Uri,[string]$OutputType)
    Trace "$Method $Uri"
    if ($Method -eq 'POST') {
        if ($Uri -ne "https://graph.microsoft.com/v1.0/users/$script:id/revokeSignInSessions") {
            throw 'Unexpected POST destination'
        }
        $script:posts++
        switch ($script:scenario) {
            'false' { return @{ value = $false } }
            'stringTrue' { return @{ value = 'true' } }
            'numericTrue' { return @{ value = 1 } }
            'arrayTrue' { return @{ value = @($true) } }
            'missingValue' { return @{} }
            'nullResponse' { return $null }
            'postError' { throw 'Simulated HTTP 403' }
            'nonTerminatingError' { Write-Error 'Simulated nonterminating error'; return @{ value = $true } }
            default { return @{ value = $true } }
        }
    }
    if ($Uri -like '*/auditLogs/*') {
        if ($script:scenario -eq 'auditError') { throw 'Simulated audit access error' }
        return @{ value = @(@{ createdDateTime = [datetimeoffset]::UtcNow.ToString('o'); activityDateTime = [datetimeoffset]::UtcNow.ToString('o'); activityDisplayName = 'Unrelated event'; result = 'success'; appDisplayName = 'Test'; status = @{ errorCode = 0 } }) }
    }
    if ($Uri -notlike '*/users/*') { throw 'Unexpected GET destination' }
    $script:reads++
    if ($script:scenario -eq 'lookupError') { throw 'Simulated 404' }
    if ($script:scenario -eq 'verifyError' -and $script:posts -gt 0) { throw 'Simulated verification GET failure' }
    $record = @{
        id = $script:id; userPrincipalName = $script:upn; userType = 'Member'
        creationType = $null; lastPasswordChangeDateTime = $script:baseline
        signInSessionsValidFromDateTime = $script:baseline
    }
    if ($script:scenario -eq 'guest') { $record.userType = 'Guest' }
    if ($script:scenario -eq 'externalMember') { $record.creationType = 'Invitation' }
    if ($script:scenario -eq 'mismatch') { $record.userPrincipalName = 'different@example.invalid' }
    if ($script:scenario -eq 'changedTarget' -and $script:reads -ge 2) { $record.userPrincipalName = 'changed@example.invalid' }
    if ($script:scenario -eq 'nullBaseline' -and $script:posts -eq 0) { $record.signInSessionsValidFromDateTime = $null }
    if ($script:posts -gt 0) {
        switch ($script:scenario) {
            'unchanged' { }
            'regressed' { $record.signInSessionsValidFromDateTime = [datetimeoffset]::UtcNow.AddDays(-3).ToString('o') }
            'staleAdvance' { $record.signInSessionsValidFromDateTime = [datetimeoffset]::UtcNow.AddDays(-1).ToString('o') }
            'future' { $record.signInSessionsValidFromDateTime = [datetimeoffset]::UtcNow.AddHours(1).ToString('o') }
            'malformedTimestamp' { $record.signInSessionsValidFromDateTime = 'not-a-date' }
            'wrongVerifyId' { $record.id = '44444444-4444-4444-4444-444444444444' }
            'delayed' { if ($script:reads -gt 3) { $record.signInSessionsValidFromDateTime = [datetimeoffset]::UtcNow.ToString('o') } }
            default { $record.signInSessionsValidFromDateTime = [datetimeoffset]::UtcNow.ToString('o') }
        }
    }
    return $record
}
function Read-Host {
    [CmdletBinding()] param([string]$Prompt)
    Trace "CONFIRM $Prompt"
    switch ($script:scenario) {
        'blankId' { return '' }
        'wrongTypedId' { return '44444444-4444-4444-4444-444444444444' }
        'noTypedId' { return 'no' }
        'promptError' { throw 'Simulated inability to read confirmation' }
        'contextAfterPrompt' { $script:ctx.TenantId = '33333333-3333-3333-3333-333333333333' }
    }
    return $script:id
}
$exports = @('Get-MgContext','Connect-MgGraph','Disconnect-MgGraph','Invoke-MgGraphRequest')
if ($script:scenario -ne 'realNonInteractive') { $exports += 'Read-Host' }
Export-ModuleMember -Function $exports
'@

$cases = @(
    @{ Name='true'; Status='AcceptedTimestampAdvanced'; Posts=1; Code=0 },
    @{ Name='false'; Status='GraphRejected'; Posts=1; Code=1 },
    @{ Name='stringTrue'; Status='RequestUnconfirmed'; Posts=1; Code=1 },
    @{ Name='numericTrue'; Status='RequestUnconfirmed'; Posts=1; Code=1 },
    @{ Name='arrayTrue'; Status='RequestUnconfirmed'; Posts=1; Code=1 },
    @{ Name='missingValue'; Status='RequestUnconfirmed'; Posts=1; Code=1 },
    @{ Name='nullResponse'; Status='RequestUnconfirmed'; Posts=1; Code=1 },
    @{ Name='postError'; Status='RequestUnconfirmed'; Posts=1; Code=1 },
    @{ Name='nonTerminatingError'; Status='RequestUnconfirmed'; Posts=1; Code=1 },
    @{ Name='unchanged'; Status='AcceptedUnverified'; Posts=1; Code=1; Audit=$true },
    @{ Name='regressed'; Status='AcceptedUnverified'; Posts=1; Code=1 },
    @{ Name='staleAdvance'; Status='AcceptedUnverified'; Posts=1; Code=1 },
    @{ Name='future'; Status='AcceptedUnverified'; Posts=1; Code=1 },
    @{ Name='malformedTimestamp'; Status='AcceptedUnverified'; Posts=1; Code=1 },
    @{ Name='wrongVerifyId'; Status='AcceptedUnverified'; Posts=1; Code=1 },
    @{ Name='nullBaseline'; Status='AcceptedUnverified'; Posts=1; Code=1 },
    @{ Name='verifyError'; Status='AcceptedUnverified'; Posts=1; Code=1 },
    @{ Name='delayed'; Status='AcceptedTimestampAdvanced'; Posts=1; Code=0; Wait=3 },
    @{ Name='guest'; Status='NotAttempted'; Posts=0; Code=1 },
    @{ Name='externalMember'; Status='NotAttempted'; Posts=0; Code=1 },
    @{ Name='mismatch'; Status='NotAttempted'; Posts=0; Code=1 },
    @{ Name='changedTarget'; Status='NotAttempted'; Posts=0; Code=1 },
    @{ Name='lookupError'; Status='NotAttempted'; Posts=0; Code=1 },
    @{ Name='contextDrift'; Status='NotAttempted'; Posts=0; Code=1 },
    @{ Name='connectError'; Status='Startup/workflow stopped'; Posts=0; Code=1 },
    @{ Name='wrongTenant'; Status='Startup/workflow stopped'; Posts=0; Code=1 },
    @{ Name='missingScope'; Status='Startup/workflow stopped'; Posts=0; Code=1 },
    @{ Name='existing'; Status='Startup/workflow stopped'; Posts=0; Code=1 },
    @{ Name='preview'; Status='Preview'; Posts=0; Code=0; Preview=$true },
    @{ Name='auditError'; Status='AcceptedTimestampAdvanced'; Posts=1; Code=0; Audit=$true },
    @{ Name='objectId'; Status='AcceptedTimestampAdvanced'; Posts=1; Code=0; ObjectId=$true },
    @{ Name='wrongObjectId'; Status='NotAttempted'; Posts=0; Code=1; WrongId=$true },
    @{ Name='multiple'; Status='NotAttempted'; Posts=1; Code=1; Multiple=$true },
    @{ Name='blankId'; Status='Skipped'; Posts=0; Code=1; Prompt=$true },
    @{ Name='wrongTypedId'; Status='Skipped'; Posts=0; Code=1; Prompt=$true },
    @{ Name='noTypedId'; Status='Skipped'; Posts=0; Code=1; Prompt=$true },
    @{ Name='promptError'; Status='NotAttempted'; Posts=0; Code=1; Prompt=$true },
    @{ Name='contextAfterPrompt'; Status='NotAttempted'; Posts=0; Code=1; Prompt=$true },
    @{ Name='realNonInteractive'; Status='NotAttempted'; Posts=0; Code=1 }
)
$passed = 0
try {
    Set-Content -LiteralPath (Join-Path $module 'Microsoft.Graph.Authentication.psm1') -Value $mock -Encoding UTF8
    # Isolation: only the fake SDK and PowerShell's built-in modules may load.
    $env:PSModulePath = (Join-Path $root 'modules') + [IO.Path]::PathSeparator + (Join-Path $PSHOME 'Modules')
    foreach ($case in $cases) {
        $env:REVOCATION_TEST_SCENARIO = $case.Name
        $env:REVOCATION_TEST_TRACE = Join-Path $root ($case.Name + '.log')
        Set-Content -LiteralPath $env:REVOCATION_TEST_TRACE -Value ''
        $quoted = $Candidate.Replace("'", "''")
        $target = 'test@example.invalid'
        if ($case.ObjectId) { $target = '22222222-2222-2222-2222-222222222222' }
        if ($case.WrongId) { $target = '44444444-4444-4444-4444-444444444444' }
        $seconds = 0
        if ($case.Wait) { $seconds = $case.Wait }
        $argsText = "& '$quoted' -TenantId '11111111-1111-1111-1111-111111111111' -Target '$target' -VerifySeconds $seconds -PollSeconds 1"
        if ($case.Multiple) { $argsText = $argsText.Replace("-Target '$target'", "-Target '$target','not-the-user@example.invalid'") }
        if ($case.Preview) { $argsText += ' -WhatIf' } else { $argsText += ' -Confirm:$false' }
        if ($case.Audit) { $argsText += ' -IncludeAuditContext' }
        $argsText += '; exit $LASTEXITCODE'
        $output = & $exe -NoLogo -NoProfile -NonInteractive -Command $argsText 2>&1 | Out-String
        $code = $LASTEXITCODE
        $trace = @(Get-Content -LiteralPath $env:REVOCATION_TEST_TRACE)
        $postCount = @($trace | Where-Object { $_ -match '^POST ' }).Count
        $validPost = @($trace | Where-Object { $_ -match '^POST ' -and $_ -notmatch '/users/22222222-2222-2222-2222-222222222222/revokeSignInSessions$' }).Count -eq 0
        $statusMatch = if ($case.Status -eq 'Startup/workflow stopped') { $output.Contains($case.Status) } else { $output.Contains('[' + $case.Status + ']') }
        $scopeOk = if ($case.Preview) { -not (($trace -join '|') -match 'User.RevokeSessions.All') } elseif ($case.Name -eq 'existing') { -not (($trace -join '|') -match 'CONNECT') } else { ($trace -join '|').Contains('User.RevokeSessions.All') }
        $orderOk = $true
        $prompts = @($trace | Where-Object { $_ -match '^CONFIRM ' })
        if ($case.Name -eq 'preview' -or $case.Name -eq 'realNonInteractive') { $orderOk = $prompts.Count -eq 0 }
        if ($case.Prompt -or $case.Posts -gt 0) { $orderOk = $prompts.Count -eq 1 -and $prompts[0].Contains('22222222-2222-2222-2222-222222222222') }
        if ($postCount -gt 0) {
            $before = @($trace | Where-Object { $_ -match '^GET .*/users/' })
            $postIndex = [array]::IndexOf($trace, ($trace | Where-Object { $_ -match '^POST ' } | Select-Object -First 1))
            $preReads = @($trace[0..($postIndex-1)] | Where-Object { $_ -match '^GET .*/users/' })
            $promptIndex = [array]::IndexOf($trace, $prompts[0])
            $lastReadIndex = [array]::LastIndexOf($trace, $preReads[-1], ($postIndex-1))
            $orderOk = $orderOk -and $preReads.Count -eq 2 -and $promptIndex -ge 0 -and $lastReadIndex -gt $promptIndex -and $postIndex -gt $lastReadIndex
        }
        if ($case.Audit) { $orderOk = $orderOk -and (($trace -join '|').Contains('AuditLog.Read.All')) -and (($trace -join '|').Contains('/auditLogs/')) }
        if ($case.Multiple) { $statusMatch = $statusMatch -and $output.Contains('[AcceptedTimestampAdvanced]') }
        if ($statusMatch -and $code -eq $case.Code -and $postCount -eq $case.Posts -and $validPost -and $scopeOk -and $orderOk) {
            $passed++
            Write-Host ("PASS {0}: {1}, POST={2}, exit={3}" -f $case.Name,$case.Status,$postCount,$code)
        } else {
            Write-Host "FAIL $($case.Name): exit=$code POST=$postCount"
            Write-Host $output
            Write-Host ($trace -join "`n")
        }
    }
    Write-Host "$passed/$($cases.Count) scenarios passed (mock Graph; no live requests)."
    if ($passed -ne $cases.Count) { exit 1 }
} finally {
    $env:PSModulePath = $originalPath
    $env:REVOCATION_TEST_SCENARIO = $originalScenario
    $env:REVOCATION_TEST_TRACE = $originalTrace
    Remove-Item -LiteralPath $root -Recurse -Force
}
