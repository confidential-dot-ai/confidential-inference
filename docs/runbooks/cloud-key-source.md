# Runbook: cloud key source

A deployment with `gateway.keySource: cloud` checks API keys at Confidential Cloud (chart README, "Confidential Cloud keys"; [api/README.md](../../api/README.md#confidential-cloud-whoami)). It is selected by `cloudKeys` in the pinned `GATEWAY_RUNTIME_CONFIG`; its one key-source exit is `cloudKeys.origin` at `gateway.cloud.address`.

## Signals

- `/ready` stays 200; an outage is no readiness signal.
- `gateway_rejections{reason="key_registry_not_ready"}` is normally zero. It rises when Cloud gives no answer (outage, `429`/`5xx`, a wrong `gateway.cloud.address` or `url` host, a TLS failure) and, briefly, for checks that straddled a clear of a full answer cache.
- A clear of the full answer cache (100,000 keys) gives a short burst of 503s for checks that straddle it, in the same counter, indistinguishable from a brief outage. Use a `for` duration (a few minutes) on the alert so a self-healing clear does not page.
- `gateway_rejections{reason="invalid_api_key"}` counts refused keys: unknown, revoked, out of credits, or of an org not in `allowedOrgs`.

## What to do

- **503 key_registry_not_ready rising**: a stale address and a wrong `url` host look the same. Check in this order:
  1. Confidential Cloud's status. If Cloud is down, kept live keys are served for up to ten minutes and new keys get 503 until it answers.
  2. The pod's `hostAliases` IP equals the rendered `gateway.cloud.address`, and `cloudKeys.origin` in the pinned settings has the intended host. A mismatch is a render or values error.
  3. From a host that can reach it, `openssl s_client -connect <address>:443 -servername <origin host>`: a certificate for the origin host means the address is right; a failure or another name means Cloud moved (see "Cloud's address changes") or the `url` host is wrong. Then check that the chain verifies against public roots (`openssl s_client ... -verify_return_error`, or `curl https://<origin host>/inference/whoami --resolve <origin host>:443:<address>`): the gateway trusts only the image's public roots, so a chain they do not accept (a private CA, an expired or incomplete chain) also gives 503 for every new key, even with the right address and name.
  4. After a spray of unknown keys, Cloud may answer `429` for the gateway's address for a while. New keys get 503. A kept answer younger than a minute is still served, so keys already seen keep working until their answer is a minute old and then also get 503 until the `429` passes; only the up-to-ten-minute stale window is dropped. After a `429` that window stays off for every answer whose check started before the gateway saw the `429`, even after the `429` has passed and a later outage begins; it comes back for answers kept by checks that started after it. A mix of 200s and 503s during a `429` is therefore expected and does not point at the address, TLS or the url host.
- **A key of a served org gets 401**: compare the pinned `cloudKeys.allowedOrgs` with the org ID in Cloud. A mismatch is a deployment change (values, new allowlist, roll), not a client error.
- `gateway_rejections{reason="invalid_api_key"}` carries no key ID in cloud mode (the ID is known only after Cloud answers), so a monitoring key's refusals look like any unknown key's; watch the monitoring probe's own results. Monitoring keys get `gateway.cloud.keyDefaults` like every key, so a low `rateLimit` also limits them.
- **Known-good keys get 401** (`gateway_rejections{reason="invalid_api_key"}` rising for keys that are live in Cloud, or for the operator's monitoring key): if `cloudKeys.allowedOrgs` and `monitoringKeyIds` match Cloud, the cause is on Cloud's side (it answers `401`/`402` for good keys); there is no gateway-side override. Fix it in Cloud, or render a new allowlist and roll (switching back to `keySource: admin` needs the admin secret, signer certificate and key hashes, which a cloud pod does not mount).
- **Cloud's address changes**: set `gateway.cloud.address` (and `url` if the host changes), render the new allowlist, roll the gateway. Until then checks fail as above.

## Revocation

A key revoked at Cloud is served for at most a minute (its kept answer, during a `429` too), extended to up to ten minutes only while Cloud gives no answer for a reason other than a `429` (which a caller can cause), and never past the `expiresAt` Cloud returned. A faster stop needs a gateway roll (the cache is in memory).
