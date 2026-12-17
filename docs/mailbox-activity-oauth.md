# Mailbox activity OAuth — security and provider readiness

This integration is intentionally not enabled by configuration alone. The current endpoint reports readiness only. It never reads a mailbox, stores provider tokens, or infers activity.

## Intended feature boundary

After the mailbox owner explicitly authorizes a provider, report whether the account has recent sent and/or received messages within a clearly stated lookback window. Read only message timestamps and folder membership. Do not retrieve or persist message bodies, subjects, recipients, attachments, or full message content. Do not send email, run SMTP probes, or use this result to claim that an arbitrary third-party address exists.

A positive result means the connected mailbox has provider-reported recent sent/received activity. A negative result means no matching message was found in the checked folders and lookback window; it does not prove that an address is invalid or permanently inactive.

## Provider permissions

### Microsoft Outlook / Microsoft Graph

- Use delegated Mail.ReadBasic for the signed-in mailbox. This exposes basic message properties but excludes message bodies, preview body, attachments, and extended properties.
- Request offline_access only if the service needs refresh tokens for a persistent connection.
- Use authorization-code flow with PKCE, cryptographically random state, exact redirect URI matching, issuer/audience validation, short-lived state, and one-time callback handling.
- Query the owner's Inbox and Sent Items folders using basic message fields such as receivedDateTime and sentDateTime; do not request body or attachments.
- Microsoft documentation: https://learn.microsoft.com/graph/permissions-reference and https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow.

### Gmail

- The narrow Gmail API scope suitable for folder/message metadata is https://www.googleapis.com/auth/gmail.metadata.
- Google classifies gmail.metadata as a restricted scope. Public production use can require OAuth verification; server-side storage/transmission of restricted data can require a security assessment. This makes Gmail production activation a compliance gate, not just a free API configuration step.
- Do not silently fall back to gmail.readonly: it is also restricted and grants broader message access.
- Google documentation: https://developers.google.com/workspace/gmail/api/auth/scopes and https://developers.google.com/identity/protocols/oauth2/production-readiness/restricted-scope-verification.

## Configuration preflight (implemented)

Outlook readiness now requires all of the following:

- MICROSOFT_CLIENT_ID
- MICROSOFT_CLIENT_SECRET
- MICROSOFT_REDIRECT_URI
- MAILBOX_TOKEN_ENCRYPTION_KEY

The redirect URI must be HTTPS. HTTP is accepted only for localhost/loopback development. Redirects containing embedded credentials, query strings, or fragments are rejected. The exact HTTPS URI must also be registered in the Microsoft app registration.

MAILBOX_TOKEN_ENCRYPTION_KEY must be a Fernet-compatible URL-safe base64 key encoding exactly 32 random bytes. Generate one locally with Python:

```python
from cryptography.fernet import Fernet
print(Fernet.generate_key().decode())
```

Store this value only in Render's private environment settings. Do not commit it, paste it into the website, or send it in chat. This preflight validates the key's format only; it does not yet encrypt or store tokens.

## Required implementation controls before activation

1. Use an owner-bound, HttpOnly, Secure, SameSite cookie and persist only a hash of the session identifier.
2. Store OAuth state, PKCE verifier, nonce (where applicable), provider, session hash, and short expiry server-side; consume state exactly once.
3. Encrypt refresh/access tokens at rest with the application encryption key held only in Render environment settings. Never log tokens or authorization codes.
4. Bind every token record to the initiating session; prevent cross-account and cross-session access.
5. Refresh tokens safely, handle revocation/expiry, and delete token records on disconnect. Offer provider revocation where supported.
6. Apply request timeouts, bounded pagination, rate-limit handling, and no-store cache headers.
7. Query only Inbox and Sent Items and only date/folder metadata. Persist only aggregate timestamps/status, not message identifiers or message content.
8. Add tests for CSRF/state replay, PKCE mismatch, expired state, provider error callbacks, token encryption/decryption, cross-session access, disconnect, refresh failure, and activity-window boundaries.
9. Keep the feature disabled until the provider's OAuth application is registered, redirect URI is verified, secrets are configured privately, and live security tests pass.

## Current environment settings

- Gmail: GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI
- Outlook: MICROSOFT_CLIENT_ID, MICROSOFT_CLIENT_SECRET, MICROSOFT_REDIRECT_URI, MAILBOX_TOKEN_ENCRYPTION_KEY
- Provider selector: MAILBOX_ACTIVITY_PROVIDER=gmail or outlook

These are app registration credentials, not mailbox-owner passwords. Never ask users to paste secrets or mailbox passwords into the chat or UI.

## Current state

GET /api/mailbox-activity/status reports authorization: not_started and activity: unknown for every state. Outlook configuration preflight is implemented, but OAuth endpoints, token encryption/storage, and Graph activity queries are not yet wired up.
