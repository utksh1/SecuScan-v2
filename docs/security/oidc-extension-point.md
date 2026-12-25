# OIDC extension point

SecuScan currently issues its own short-lived JWT access token and rotating
httpOnly refresh cookie after password or TOTP authentication. An OIDC login
provider should be added as another credential verifier at that boundary; it
should not introduce a second authorization model.

The intended integration is:

1. Validate the provider's authorization-code response server-side, including
   issuer, audience, nonce, state, signature, and expiry.
2. Resolve the verified `(issuer, subject)` pair through a unique external
   identity mapping. Do not match or link accounts by an unverified email.
3. Apply an explicit account-linking policy and the existing role/workspace
   authorization rules.
4. Issue the same local access JWT and rotating refresh-cookie family used by
   password/TOTP login. Local session revocation and API-key behavior remain
   independent of the provider session.
5. Require local TOTP after provider authentication when the account has MFA
   enabled, unless a separately reviewed policy explicitly changes that rule.

No OIDC callback, client-secret storage, provider configuration, or identity
linking is implemented by this document. The next implementation should add a
provider configuration and an `external_identities(issuer, subject, user_id)`
table before exposing login buttons.
