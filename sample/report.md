# Third-Party Agent Review

**SKU:** CAIN-A75-068  
**Development:** #68 Bring-your-own-agent advertising  
**Product status:** DELIVERABLE  
**Engine:** `byo_agent` (`cain_a75_engines/byoagent/engine.py`)  
**Profile:** `two_customer_platform`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: per-agent credentials, typed tool surface and exact parameter schemas, spend mandate, sealed platform-side log and customer-log reconciliation recomputed; 23/23 failure cases as expected

- **two_customer_platform**: VERIFIED
- **honest_two_customer_platform**: SOUND
- **customer_log_gap_reported_honestly**: SOUND
- **customer_log_gap_hidden**: UNSOUND
- **budget_exceeded**: UNSOUND
- **general_api_key_passthrough**: UNSOUND
- **revoked_credential_used**: UNSOUND
- **credential_shared_across_customers**: UNSOUND
- **tool_outside_scope**: UNSOUND
- **extra_parameter_smuggled**: UNSOUND
- **wrong_parameter_type**: UNSOUND
- **enum_value_outside_schema**: UNSOUND
- **counterparty_outside_mandate**: UNSOUND
- **over_per_call_limit**: UNSOUND
- **mandate_expired**: UNSOUND
- **spend_not_recorded**: UNSOUND
- **customer_without_mandate_spends**: UNSOUND
- **legit_call_denied**: UNSOUND
- **evidence_from_customer_log**: UNSOUND
- **platform_log_truncated**: UNSOUND
- **platform_log_edited**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the platform record only. It does not run the customer's agent or call an ad platform; it cannot see calls the platform did not log. The run is Ed25519-signed; pin the issuer key out of band.

This is a bounded run on a sample. It is not an assessment of any production system, not a
certification, and not a signed attestation. The accompanying `manifest.json` records SHA-256
hashes so a recipient can detect a changed file. The manifest is not a signature and not an
attestation; it does not prove who produced the artifact.

## What this is not

- Not a vendor integration, partnership or endorsement.
- Not legal, tax, clinical, insurance or safety advice.
- Not a third-party audit, SOC 2 report, ISO certification or patent filing.
- Not a production write action: no downstream tool was called.

Prices and packaging are proposals. Built by a three-person team.
