# Componenta Auth Remember Me

## Revoke browser access together

With componenta/auth-session ^2.2 and componenta/auth-session-http ^4.3, use a single writer transaction and the same owner lock for revoke, restore, rotation, binding and issuance. Run the following adapter inside AuthSessionRevokeHandler's transaction. Any storage error must escape and roll back both updates.

```php
use Componenta\Auth\RememberMe\RememberMeManagerInterface;
use Componenta\Auth\Session\{OwnedSessionRevokerInterface, RevocationReason};
use Componenta\Identity\UuidInterface;

$owned = new readonly class($sessions, $remember) implements OwnedSessionRevokerInterface {
    public function __construct(
        private OwnedSessionRevokerInterface $sessions,
        private RememberMeManagerInterface $remember,
    ) {}

    public function revokeOwned(UuidInterface $subjectId, UuidInterface $sessionId, RevocationReason $reason): bool
    {
        if (!$this->sessions->revokeOwned($subjectId, $sessionId, $reason)) {
            return false;
        }
        $this->remember->revokeForSession($sessionId);
        return true;
    }
};
```

For grouped revocation decorate the manager's revokeAll method. Call `$sessions->revokeAll($subjectId, $exceptSessionId, $reason)` and `$remember->revokeAllForSubject($subjectId, $exceptSessionId)` under the same lock. Only the server may supply the current UUID as the exception. Use null for all sessions, recovery, password change, factor replacement or disabling an account. Pass both transports to `new SessionSignOut($sessionCookie, $rememberCookie)`. Apply queued removals after commit. For ordinary logout wrap AuthSessionLogoutHandler in RememberMeLogoutHandler so even an expired session can clear the presented persistent credential.

For separate stores block restoration and new issuance first, record a durable operation ID and retry only incomplete steps before unblocking. Do not return success until every required revocation is durable.

Rotating persistent convenience grants for Componenta Auth 5.

Remember-me is deliberately separate from the active authentication session.
A valid remember grant proves possession of a persistent browser credential,
then creates a fresh non-persistent `AuthSession`.

The database manager requires `cycle/database ^2.24.2`.

Security properties:

- selector + validator credentials with rotating validators;
- only selector/verifier hashes are persisted;
- replay of a superseded validator is treated as compromise;
- compromise revokes the remembered grant and all active sessions for the affected subject;
- successor grants and newly issued sessions use request-scoped discard
  compensation until response publication succeeds;
- remember-me evidence is marked only as a persistent_grant and never claims
  possession-factor, MFA or phishing resistance.

## Grant publication

`RememberMeGrantPublisher` publishes immediately when the request has no
`CredentialTransportState`. When authentication middleware owns a state, the
publisher queues the grant and its failure compensation there and returns the
unchanged response. The owning middleware publishes the queue after downstream
handling.

This preserves the latest explicit grant when a request has already queued a
remember-me rotation. Issuing a new persistent grant for the restored current
session does not discard that session's pending publication. Cancellation,
terminal clear, or failed publication revokes the unpublished persistent grant.

Rotation and session binding recheck expiry after their writes; an idempotent
binding retry rechecks it after reading the writer. Rotation preserves the
original deadline. An expired replacement is never returned, and failed binding
uses the existing session publication compensation.

## Version 3 compatibility

Version 4 requires `componenta/auth ^5.0`, `componenta/auth-http ^2.2`,
`componenta/auth-session ^2.1` and `componenta/auth-session-http ^4.0`.
Its browser security contract uses `componenta/http-csrf-middleware ^4.0.2`, which validates
Origin/Referer on unsafe requests and rejects missing origin metadata by
default. Upgrade the session HTTP and CSRF packages together; do not disable
origin validation to preserve older clients.

See [the changelog](CHANGELOG.md) for migration details. Session issuance
continues to use the shared Componenta Auth session APIs; this package does
not create an independent session or CSRF stack.

### Cookie transport

The remember-me transport uses componenta/http-cookie. Original Cookie fields take precedence over parsed parameters; malformed fields and duplicate credential names are rejected rather than falling back to parsed parameters. The transport decodes wire values once and enforces the shared configurable CookieHeaderLimits. It issues a host-only Secure, HttpOnly cookie with Path=/ and the configured SameSite policy. Conflicting response scopes or unclassifiable Set-Cookie fields raise TransportException; unrelated classifiable fields are retained. Expiry is calculated with the injected PSR-20 clock.

The concrete cookie transports delegate host-only cookie extraction, value
publication and removal to `Componenta\Auth\Http\CredentialCookie`.
Credential-specific validation and lifetime decisions remain in this package.

Before the rotation is transferred to request-scoped transport state, the
strategy owns its compensation. A failure resolving or comparing identities,
reading the context, or constructing the authentication result revokes the
unpublished successor. A successful transfer registers compensation once,
including synchronous cancellation when the transport state is already cleared.

During session restoration the queued session revocation callback is the sole
owner of the new session's compensation. Binding refusal, binding exceptions
and downstream exceptions cancel pending publication before returning to an
outer error handler. The terminal cleanup also compensates work registered
reentrantly by discard callbacks. A denied binding clears all identity/session
attributes from the downstream request.

### Logout failure semantics

Remember-me logout uses the built-in session handler's LogoutRequestGuard
before revoking anything. When wrapping a custom session logout handler,
pass a LogoutRequestGuard explicitly. Configure the public HTTPS origin on
the guard if it differs from the request URI seen by the application.

Logout cancels deferred publication, revokes persistent grants linked to the
trusted request session, attempts revocation of an unambiguously presented
remember-me credential, and invokes active-session logout. Failure of one
step does not suppress the independent revocation steps. A partial failure
never returns success; infrastructure failures take precedence over malformed
client input. Ambiguous wire cookies are never replaced by parsed parameters.

Restoration checks that the request identity owns the rotation and that the
request transport is not already terminally cleared. Invalid contexts revoke
the rotation and discard pending publication before raising a configuration
error; a recovered downstream error cannot publish the rejected credential.

Compensation of an unpublished initial Remember Me grant uses `revokeGrant()`.
The storage matches the initial generation, selector, verifier, subject and
session in one conditional deletion. Rotation compensation also matches its
subject and generation, and remains valid after binding the rotation to a
new session. Explicit logout retains `revokeCredential()` for revocation of
the stable grant and its successors. Custom managers must implement the new
compensation method for the upcoming major version.

Before the restored session is exposed to the application, the middleware
checks the issued grant's subject, completes the rotation binding, and verifies
that the grant is still current. A failed or stale binding, a stale session, or
terminal cancellation must not leave an authenticated request or queued cookie.

Initial Remember Me issuance rechecks expiry after persistence. An expired
or failed completion cancels only the matching initial grant; previous
unrelated grants and newer generations are not revoked by compensation.

Restored session grants are checked again at completion of the shared HTTP
credential publication batch. Their validation scope matches session grant
publication, so a subsequent rotation of the same session supersedes the
old assertion. A stale final grant or failed lookup aborts publication and
compensates the unpublished session and persistent rotation.

Rotation validates stored identity, session and generation before mutation,
and matches these together with the verifier and expiration snapshot. A late
or failed completion cancels only the newly written generation. Compromise
reporting requires a successful conditional deletion of a live grant with a
mismatching verifier and the observed subject. An expired or already removed
grant does not trigger another account-wide session revocation. A grant
that expires while the conditional deletion waits stays deleted. In that
case rotation returns `null` without reporting a compromise. The cutoff is the
completion of the deletion call. If the clock fails at that point, the last
confirmed live observation stands so the strategy still attempts to revoke
the subject's sessions. Errors during session revocation propagate.
