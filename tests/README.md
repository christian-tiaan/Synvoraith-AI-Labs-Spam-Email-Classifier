# Test suite

Run the automated checks from the repository root:

```powershell
python -m unittest discover -s tests -v
python -m scripts.check_frontend
python -m pip install pip-audit
pip-audit -r requirements.txt
```

GitHub Actions runs the tests, frontend validation, and dependency audit on Python 3.11 and 3.13. Dependabot checks Python packages and GitHub Actions weekly.

Coverage includes:
- OTP issuance, expiry, cooldown, single-use confirmation, retry limits, atomic send reservations, and activity records
- SMTP TLS ordering and failure handling
- Admin login, persisted concurrent-attempt throttling, lockout expiry, keyed client identifiers, session persistence and logout revocation
- Hosted database readiness and browser security headers, including the frontend Content Security Policy
- Resend webhook signature rejection, payload-size checks, multi-recipient deduplication, inbound event attribution, and privacy checks proving message content/attachments are not persisted
- Training corpus download and archive extraction limits
- Frontend JavaScript syntax, local-only script references, and rejection of inline scripts/event handlers
- Admin dashboard markup regression check ensuring all 18 statistics cards are unique sibling elements, not accidentally nested

The webhook tests mock the Svix signature verifier. Configure a real Resend webhook and test its delivery only after deployment with the real signing secret. The automated tests do not prove real mailbox delivery, provider configuration, live Neon connectivity, or production proxy/network behavior.
