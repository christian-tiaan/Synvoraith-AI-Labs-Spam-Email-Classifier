# Mailbox activity OAuth — security and provider readiness

The readiness endpoint reports configuration. Outlook authorization supports owner sign-in, PKCE, one-time state, OIDC nonce and Microsoft ID-token validation, Microsoft Graph identity confirmation, and encrypted token storage. After the owner connects, the activity endpoint refreshes tokens when needed and reads only the newest Inbox and Sent Items timestamps in a fixed 30-day window.

## Intended feature boundary

After the mailbox owner explicitly authorizes a provider, report whether the account has recent sent and/or received messages within a clearly stated lookback window. Read only message timestamps and folder membership. Do not retrieve or persist message bodies, subjects, recipients, attachments, or full message content. Do not send email, run SMTP probes, or use this result to claim that an arbitrary third-party address exists.

A positive result means the connected mailbox has provider-reported recent sent/received activity. A negative result means no matching message was found in the checked folders and lookback window; it does not prove that an address is invalid or permanently inactive.

## Provider permissions

### Microsoft Outlook / Microsoft Graph

- Use delegated Mail.ReadBasic for the signed-in mailbox. Add User.Read only to verify the connected account identity through the Microsoft Graph /me endpoint; this does not grant message-body access. This exposes basic message properties but excludes message bodies, preview body, attachments, and extended properties. Request the OIDC `openid` scope to validate the signed-in identity token.
- Request offline_access only if the service needs refresh tokens for a persistent connection.
- Use authorization-code flow with PKCE, cryptographically random state and OIDC nonce, exact redirect URI matching, short-lived state, and one-time callback handling. Validate the Microsoft ID-token RS256 signature against Microsoft-published JWKS and verify issuer, audience, tenant, expiry, issued-at, and nonce before accepting the mailbox identity. Fail closed if metadata, signing keys, or claims cannot be validated.
- The live activity route queries only the owner's Inbox and Sent Items, selects only receivedDateTime or sentDateTime, filters to the last 30 days, orders newest-first, and requests at most one result per folder. It does not request body, subject, preview, sender, recipient, attachment, or message identifiers.
- Microsoft documentation: https://learn.microsoft.com/graph/permissions-reference and https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow.

### Gmail

- The narrow Gmail API scope suitable for folder/message metadata is https://www.googleapis.com/auth/gmail.metadata.
- Google classifies gmail.metadata as a restricted scope. Public production use can require OAuth verification; server-side storage/transmission of restricted data can require a security assessment. This makes Gmail production activation a compliance gate, not just a free API configuration step.
- Do not silently fall back to gmail.readonly: it is also restricted and grants broader message access.
- Google documentation: https://developers.google.com/workspace/gmail/api/auth/scopes and https://developers.google.com/identity/protocols/oauth2/production-readiness/restricted-scope-verification.

## Required implementation controls before activation

1. Use an owner-bound, HttpOnly, Secure, SameSite cookie and persist only a hash of the session identifier.
2. Store OAuth state, PKCE verifier, OIDC nonce, provider, session hash, and short expiry server-side; consume state exactly once and validate ID-token signature, issuer, audience, tenant, expiry, and nonce.
3. Encrypt refresh/access tokens at rest with an application encryption key held only in Render environment settings. Never log tokens or authorization codes.
4. Bind every token record to the initiating session; prevent cross-account and cross-session access.
5. Refresh tokens safely, handle revocation/expiry, and delete local token records on disconnect. Microsoft sign-in revocation is not currently automated; users can revoke app consent in Microsoft account security settings.
6. Apply request timeouts, bounded pagination, rate-limit handling, and no-store cache headers.
7. Query only Inbox and Sent Items (or Gmail INBOX and SENT labels) and only date/folder metadata. Persist only aggregate timestamps/status, not message identifiers or message content.
8. Add tests for CSRF/state replay, PKCE mismatch, expired state, provider error callbacks, token encryption/decryption, cross-session access, disconnect, refresh failure, and activity-window boundaries.
9. Keep mailbox connection unavailable until the provider's OAuth application is registered, redirect URI is verified, secrets are configured privately, and the applicable provider review requirements are met.

## Current environment settings

- Outlook token encryption: MAILBOX_TOKEN_ENCRYPTION_SECRET (at least 32 characters; Render-generated secret is suitable).
- Optional Microsoft tenant: MICROSOFT_TENANT_ID (defaults to common).
- Gmail: GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI
- Outlook: MICROSOFT_CLIENT_ID, MICROSOFT_CLIENT_SECRET, MICROSOFT_REDIRECT_URI
- Provider selector: MAILBOX_ACTIVITY_PROVIDER=gmail or outlook

These settings are credentials for the app registration, not the mailbox owner's password. Never ask users to paste secrets or mailbox passwords into the chat or UI.

## Current state

GET /api/mailbox-activity/status reports configuration readiness. Outlook owner authorization and timestamp-only Inbox/Sent Items activity routes are implemented. Activity remains unknown until the mailbox owner connects Outlook and runs a check. The production Render service still requires MICROSOFT_CLIENT_ID, MICROSOFT_CLIENT_SECRET, and MICROSOFT_REDIRECT_URI before owner sign-in can be enabled. Disconnect deletes locally stored encrypted tokens; it does not guarantee provider-side grant revocation.
