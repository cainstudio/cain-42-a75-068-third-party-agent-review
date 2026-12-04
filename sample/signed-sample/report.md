# CAIN-A75-068 Third-Party Agent Review

**Verdict:** VERIFIED

> Recomputes every call a customer-supplied agent made on a platform: per-agent credentials, a typed tool surface instead of a general API key, a spend mandate, and platform-side chained evidence reconciled against the customer's own log.

| # | Verdict | Calls | Allowed | Denied | Spent | Failed checks |
|---|---|---|---|---|---|---|
| 0 | SOUND | 6 | 3 | 3 | cust:acme 700.0 |  |

## What this proves and what it does not
- Proves: every call's decision equals the one recomputed from a per-agent, unexpired, unrevoked, correctly scoped credential, a typed tool surface with exactly matching parameters, and the customer's spend mandate; the platform's own log is an unbroken sealed SHA-256 chain used as the evidence source; and the reconciliation with the customer's log is honest.
- Does not prove: that the platform log is complete, that the ad platform executed what was allowed, or that the customer's agent is benign. It is a platform-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key FVzAtnSuFBxl/MSN/gQPlIMOlFHOrcdX2Fsx08N/lXg=`
