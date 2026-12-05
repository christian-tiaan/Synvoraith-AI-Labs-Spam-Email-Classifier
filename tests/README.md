# Test suite

Run the automated checks from the repository root:

```powershell
python -m unittest discover -s tests -v
```

The GitHub Actions workflow runs the same suite on Python 3.11 and 3.13.

Coverage includes:
- OTP issuance, expiration/retry handling, and activity records
- Admin login/session access and six-digit OTP input validation
- Readiness health checks when the trained model is absent or loaded
- Resend webhook signature rejection, inbound event capture, and duplicate-event idempotency
- Admin aggregation of inbound email activity

The Resend webhook tests mock the signature verifier; configure a real Resend webhook and test delivery only after the service is deployed with a real signing secret.
