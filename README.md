# Revoke Microsoft Entra user sign-in sessions — 2.0.1 review candidate

**Original project:** Todd Maxey, [Azure-User-Token-Revocation-Script](https://github.com/ToddMaxey/Azure-User-Token-Revocation-Script). Source reviewed: default branch `Revoke_User_Tokens.ps1`, blob `eaf1e00633034aadfee646f1298eb3705ffc2417`.

> **Review candidate — not production validated.** [Revoke_User_Tokens.ps1](./Revoke_User_Tokens.ps1) is the proposed 2.0.1 implementation. Offline tests passed; live Graph and Windows PowerShell 5.1 validation are still pending. Use only a disposable test account in a dedicated lab tenant until those checks have been completed. The [2024 Initial Release](https://github.com/ToddMaxey/Azure-User-Token-Revocation-Script/releases/tag/Initial) distributes a separate legacy asset and is not this candidate.

## What changed

The original requests only read scopes, ignores the Boolean result of the revocation command, and treats a changed sign-in timestamp as proof of revocation. The new build separates the API's acknowledgement from independently observed directory state.

- Uses Microsoft Graph v1.0 with `User.RevokeSessions.All` and `User.Read.All`. `AuditLog.Read.All` is requested only with `-IncludeAuditContext`. An appropriate Entra role and consent are also required.
- Requires an explicit tenant GUID, validates the delegated authentication context, displays the exact UPN and immutable object ID, and prompts for confirmation. A separate exact GUID re-entry is required even if standard PowerShell confirmation is suppressed by `-Confirm:$false` or Yes to All. Blank, wrong, refused, or unavailable typed input prevents the POST. `-WhatIf` remains read-only and requires no typed confirmation. Subsequent reads and the POST use the immutable object ID. Guest and invitation-origin accounts are blocked as a precaution. User type and creation type do not establish home-tenant authority for every external account; independently verify ambiguous identities.
- Captures the session-validity timestamp immediately before submission, requires an actual Boolean true from Graph, and polls the same object's timestamp. A usable pre-request baseline is required to establish advancement.
- Treats old, regressed, unchanged, implausibly future, unreadable, or missing timestamps conservatively. Recent advancement is corroboration, not attribution of the change to this call alone. A two-minute clock-skew tolerance is allowed; keep the operator's clock synchronized.
- Keeps prompt-driven multi-user use and optional before/after sign-in and directory audit context. It corrects the password timestamp property to `lastPasswordChangeDateTime`. Audit failures and new sign-in times never determine the revocation outcome.
- No automatic module installation, process execution policy change, password reset, or account disablement. No script-level POST retry; SDK retry behavior is separate.
- The script emits structured per-target records and nonzero exit status when any target was skipped, failed, or not independently verified.

## Status interpretation

| Status | Meaning |
|---|---|
| AcceptedTimestampAdvanced | Graph returned Boolean true, and the target's session-validity timestamp advanced within a plausible window. |
| AcceptedUnverified | Graph returned true, but no qualifying timestamp advance could be verified. Investigate before claiming success. |
| GraphRejected | Graph returned Boolean false. |
| RequestUnconfirmed | HTTP/transport error or unexpected response. The request outcome is not confirmed. Verify independently before retrying. |
| NotAttempted | Target resolution, context, or preflight failed before POST. |
| Preview | WhatIf; no POST sent. |
| Skipped | Operator declined or did not enter the exact resolved object ID. No POST sent. |

None of these statuses means an incident has been contained. Graph revocation invalidates prior refresh tokens and Entra session cookies, subject to propagation. Already issued access tokens and application-managed sessions may remain usable. External users must be handled in their home tenant. Follow the relevant incident-response procedure, including password recovery or reset, account controls, and independent investigation as appropriate.

## Lab validation instructions

Use a disposable member account in a dedicated tenant. The script is intended for Windows PowerShell 5.1 and PowerShell 7, but actual Windows/tenant integration has not been tested. This implementation targets the Global cloud only. Use an approved version of the Microsoft.Graph.Authentication module in a fresh PowerShell process with no existing Graph authentication context. If a persisted connection is present, consciously disconnect it in accordance with your operating procedures rather than overwriting it implicitly.

1. Run the offline regression suite from the repository root:

   ```powershell
   pwsh -NoProfile -File .\Test-Revoke_User_Tokens.ps1
   ```

2. Preview the exact account without submitting a revocation. Replace the tenant GUID and UPN with disposable lab values:

   ```powershell
   .\Revoke_User_Tokens.ps1 -TenantId '11111111-1111-1111-1111-111111111111' -Target 'test@example.invalid' -WhatIf
   ```

3. In a fresh process, run the same command without `-WhatIf`, optionally adding `-IncludeAuditContext`. Check the tenant, operator identity, UPN, object ID and prompt before authorizing. Retype the exact displayed object GUID as the independent confirmation. Press Enter without an ID to skip. The read-only context appears before the authorization step. The action can disrupt that test account's sign-ins.
4. Verify the actual service response and `signInSessionsValidFromDateTime`. Compare with tenant logs and confirm refresh-token redemption fails after propagation using a disposable test client. Avoid exporting credentials or tokens. Do not infer failure if new sign-ins occur.
5. Exercise permission denial, missing module, target lookup failure, delayed readback, guest/external target, mismatched or empty typed object ID, noninteractive confirmation failure, changed identity/tenant after confirmation, and cancellation. Validate both Windows PowerShell 5.1 and PowerShell 7 before publication. The 180-second default is a polling window, not a hard timeout on individual SDK HTTP requests.

## Test evidence

- PowerShell 7.4.22 (Linux): script parser and 39 entry-point mock regression scenarios passed. The isolated test module makes no network calls; no real Graph credentials were used.
- Official Graph Authentication SDK 2.42.0: imported offline; verified the actual Connect-MgGraph parameter names, Invoke-MgGraphRequest HashTable output type, and authentication context property names. No API methods were invoked.
- Live Graph v1.0 and Windows PowerShell 5.1 integration: pending test-tenant validation.

See [test-results-2.0.1.txt](./test-results-2.0.1.txt) for the scenario list. The tests run locally with a fake Graph module and do not connect to Microsoft Entra.

## Legacy release and promotion

The [2024 Initial Release](https://github.com/ToddMaxey/Azure-User-Token-Revocation-Script/releases/tag/Initial) includes a distinct download named `Azure-User-Token-Revocation-Script.ps1`. Its bytes were not validated in the 2.0.1 tests. Treat that asset as legacy; do not assume it has the safeguards described here. A branch update does not replace an existing release asset. Promote 2.0.1 only after lab validation and update release notes to identify the applicable version without silently replacing the legacy download.

## Microsoft references

- [revokeSignInSessions — permissions, response and external-account limitations](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0)
- [User resource properties](https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0)
- [Graph PowerShell authentication and process-scoped connections](https://learn.microsoft.com/en-us/powershell/microsoftgraph/authentication-commands)
- [Invoke-MgGraphRequest](https://learn.microsoft.com/en-us/powershell/module/microsoft.graph.authentication/invoke-mggraphrequest)
- [Entra activity logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-analyze-activity-logs)

