# Revoke Microsoft Entra user sign-in sessions

[Revoke_User_Tokens.ps1](./Revoke_User_Tokens.ps1) on `main` attempts to revoke a user's sign-in sessions, displays recent sign-in activity and reminds the operator to arrange a password reset. The [Initial release](https://github.com/ToddMaxey/Azure-User-Token-Revocation-Script/releases/tag/Initial) distributes a separate asset named `Azure-User-Token-Revocation-Script.ps1`. The behavior described here applies to the file on `main`.

> **The script can report success without confirming revocation.** It requests only read permissions, does not check the revocation command's return value and treats a changed sign-in timestamp as proof of success. Verify the action independently before declaring an incident contained.

## What revocation changes

When Microsoft Graph processes a successful request, it advances the user's `signInSessionsValidFromDateTime`. Earlier refresh tokens and Microsoft Entra browser session cookies become invalid. Propagation can take several minutes. Applications may continue to accept previously issued access tokens or their own session cookies. External users authenticate through their home tenant, so revocation in the resource tenant does not revoke their home-tenant sessions.

The script does **not** change a password, disable an account or remove authentication methods. Its password-reset message is an instruction to the operator. Follow the organization's account recovery procedure and use a trusted channel to contact the user.

## Check prerequisites and effects

| Area | Current behavior |
|---|---|
| Local PowerShell session | The script attempts to set the process execution policy to `RemoteSigned` and install missing Graph Authentication, Users and Reports modules. It defines an administrator check but never calls it. |
| Revocation command | `Revoke-MgUserSignInSession` belongs to `Microsoft.Graph.Users.Actions`. The script does not ensure that this module is installed. |
| Graph permissions | The connection asks for `User.Read.All`, `AuditLog.Read.All` and `Directory.Read.All`. These alone cannot revoke sessions. Microsoft lists `User.RevokeSessions.All` as the least-privileged delegated permission for the action. The operator must also be authorized for the target user. |
| Target selection | The script accepts a UPN or object ID and attempts revocation after the initial sign-in lookup. There is no separate target confirmation or dry-run mode. |

## Evaluate with a test account

Use a dedicated test tenant and account where disrupting sign-in is acceptable. Confirm the tenant, UPN and object ID independently. Record the UTC start time and the user's existing session-validity timestamp. Check whether the revocation command is available before running the file.

```powershell
Get-Command Revoke-MgUserSignInSession -ErrorAction Stop
```

From the folder containing the script, run the following command.

```powershell
.\Revoke_User_Tokens.ps1
```

Authenticate when prompted and enter the test account's UPN. The script displays recent sign-in information, attempts revocation, queries password information, waits 30 seconds, then looks for audit and sign-in events. Enter `No` when asked about another user. Treat errors from Graph as unresolved even if the console subsequently announces success. Keep sign-in and audit output in a restricted location.

## Verify what happened

1. **Check the request.** Review the Graph response and errors. The script prints a revocation message immediately after the command without testing its result.
2. **Check the directory.** In an independently authenticated read session, compare the user's session-validity timestamp before and after the attempt. The following example also retrieves the documented password timestamp. Replace the example UPN with the intended test account.

   ```powershell
   Get-MgUser -UserId 'testuser@contoso.com' -Property Id,UserPrincipalName,SignInSessionsValidFromDateTime,LastPasswordChangeDateTime |
       Select-Object Id,UserPrincipalName,SignInSessionsValidFromDateTime,LastPasswordChangeDateTime
   ```

   The script itself requests `passwordLastSet`. Microsoft Graph exposes `lastPasswordChangeDateTime`, which can also reflect password creation.
3. **Correlate the audit event.** Match the target object ID, actor, result and UTC time to this operation. The built-in search checks a UPN against the original input, even if an object ID was entered, and applies no time window. An old result can match, and a recent event may take time to appear.
4. **Check continuing access separately.** A new sign-in record can represent a failed attempt. An unchanged timestamp only means the two queries returned the same time. Neither result establishes whether an existing application session still works.

## Microsoft references

- [Revoke sign-in sessions and required permissions](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0)
- [Revoke-MgUserSignInSession and its module](https://learn.microsoft.com/en-us/powershell/module/microsoft.graph.users.actions/revoke-mgusersigninsession?view=graph-powershell-1.0)
- [Microsoft Graph user properties](https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0)
- [Emergency access revocation, existing access tokens and application sessions](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access)
