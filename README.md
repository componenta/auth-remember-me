# Componenta Auth Remember Me

Rotating persistent convenience grants for Componenta Auth 4.

Remember-me is deliberately separate from the active authentication session.
A valid remember grant proves possession of a persistent browser credential,
then creates a fresh non-persistent `AuthSession`.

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

Version 3 requires `componenta/auth ^4.0.0`, `componenta/auth-http ^2.0.0`,
`componenta/auth-session ^2.0.0` and `componenta/auth-session-http ^3.0.0`.
Its browser security contract uses `componenta/http-csrf-middleware ^4.0.0`, which validates
Origin/Referer on unsafe requests and rejects missing origin metadata by
default. Upgrade the session HTTP and CSRF packages together; do not disable
origin validation to preserve older clients.

See [the changelog](CHANGELOG.md) for migration details. Session issuance
continues to use the shared Componenta Auth session APIs; this package does
not create an independent session or CSRF stack.
