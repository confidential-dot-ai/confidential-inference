# Runbook: cloud key source

A deployment with `gateway.keySource: cloud` checks API keys at Confidential Cloud (chart README, "Confidential Cloud keys"; [api/README.md](../../api/README.md#confidential-cloud-whoami)). It is selected by `cloudKeys` in the pinned `GATEWAY_RUNTIME_CONFIG`; its one key-source exit is `cloudKeys.origin` at `gateway.cloud.address`.

## Signals

- `/ready` does not follow the key checks: a Cloud outage is no readiness signal. With a live catalog (`gateway.providerFeed.pricingUrl` set to an inference endpoint's catalog), a new pod answers `503 catalog_not_ready` until it accepts a first catalog, and for good with a wrong catalog URL or token or an empty catalog; a pod that has accepted one stays ready and keeps it when later polls fail.
- `gateway_rejections{reason="key_registry_not_ready"}` is normally zero. It rises when Cloud gives no answer (outage, `429`/`5xx`, a wrong `gateway.cloud.address` or `url` host, a TLS failure) and, briefly, for checks that straddled a clear of a full answer cache.
- A clear of the full answer cache (100,000 keys) gives a short burst of 503s for checks that straddle it, in the same counter, indistinguishable from a brief outage. Use a `for` duration (a few minutes) on the alert so a self-healing clear does not page.
- `gateway_rejections{reason="invalid_api_key"}` counts refused keys: unknown, revoked, out of credits (only with `allOrgs` or usage reports), or of an org not in `allowedOrgs` (none with `allOrgs`).

## What to do

- **503 key_registry_not_ready rising**: a stale address and a wrong `url` host look the same. Check in this order:
  1. Confidential Cloud's status. If Cloud is down, kept live keys are served for up to ten minutes and new keys get 503 until it answers.
  2. The pod's `hostAliases` IP equals the rendered `gateway.cloud.address`, and `cloudKeys.origin` in the pinned settings has the intended host. A mismatch is a render or values error.
  3. From a host that can reach it, `openssl s_client -connect <address>:443 -servername <origin host>`: a certificate for the origin host means the address is right; a failure or another name means Cloud moved (see "Cloud's address changes") or the `url` host is wrong. Then check that the chain verifies against public roots (`openssl s_client ... -verify_return_error`, or `curl https://<origin host>/inference/whoami --resolve <origin host>:443:<address>`): the gateway trusts only the image's public roots, so a chain they do not accept (a private CA, an expired or incomplete chain) also gives 503 for every new key, even with the right address and name.
  4. After a spray of unknown keys, Cloud may answer `429` for the gateway's address for a while. New keys get 503. A kept answer younger than a minute is still served, so keys already seen keep working until their answer is a minute old and then also get 503 until the `429` passes; only the up-to-ten-minute stale window is dropped. After a `429` that window stays off for every answer whose check started before the gateway saw the `429`, even after the `429` has passed and a later outage begins; it comes back for answers kept by checks that started after it. A mix of 200s and 503s during a `429` is therefore expected and does not point at the address, TLS or the url host.
- **A key of a served org gets 401**: the key is unknown or revoked in Cloud or, with `allOrgs` or usage reports, its org is out of credits. Without `allOrgs`, also compare the pinned `cloudKeys.allowedOrgs` with the org ID in Cloud. A mismatch is a deployment change (values, new allowlist, roll), not a client error.
- `gateway_rejections{reason="invalid_api_key"}` carries no key ID in cloud mode (the ID is known only after Cloud answers), so a monitoring key's refusals look like any unknown key's; watch the monitoring probe's own results. Monitoring keys get `gateway.cloud.keyDefaults` like every key, so a low `rateLimit` also limits them.
- **Known-good keys get 401** (`gateway_rejections{reason="invalid_api_key"}` rising for keys that are live in Cloud, or for the operator's monitoring key): if `cloudKeys.allowedOrgs` and `monitoringKeyIds` match Cloud, the cause is on Cloud's side (it answers `401` for good keys or, with `allOrgs` or usage reports, `402` for an org with credits); there is no gateway-side override. Fix it in Cloud, or render a new allowlist and roll (switching back to `keySource: admin` needs the admin secret, signer certificate and key hashes, which a cloud pod does not mount).
- **A roll stalls with the new pod at `503 catalog_not_ready`**: the catalog, not the keys. Read `gateway_pricing_fetch_failed_total{reason}` and the catalog URL and token, and leave the old pod serving: the roll waits for the new pod (`maxUnavailable: 0`). `http_status` on every poll usually means the catalog token's key was revoked or expired; `empty_catalog` means Cloud lists no deployment for the endpoint, often one left out for want of a usable price. Do not restart or delete the serving pod while this holds: the gateway reads the token once, at start, and a replacement is not ready until it loads a catalog. Fix the token or the record, then let the new pod come up beside the old one.
- **Cloud's address changes**: set `gateway.cloud.address` (and `url` if the host changes), render the new allowlist, roll the gateway. Until then checks fail as above.

## Usage reports (`gateway.usage.enabled`)

To turn usage on for a cloud deployment, bind the reporter key before the roll: Cloud accepts a request only until shortly after its hour ends (the hour plus its grace, 15 minutes today) and refuses it for good after that, so usage queued while the key is unbound for longer is lost.

1. Write the reporter secret, 32 or more random bytes, to `/confidential-inference/gateway/usage-reporter` in the Trust Authority input.
2. On a trusted host that holds the secret (in a file `secret`, exactly the bytes written in step 1), derive its public key:

   ```sh
   python3 -I -c 'import hmac, sys
   label = b"confidential.ai/gateway-usage-reporter-key/v1"
   seed = hmac.new(open("secret", "rb").read(), label, "sha256").digest()
   sys.stdout.buffer.write(bytes.fromhex("302e020100300506032b657004220420") + seed)' \
     | openssl pkey -inform DER -pubout
   ```

   This is the gateway's derivation: HMAC-SHA256 of the label keyed by the secret's bytes as they are (a trailing newline changes the key), taken as an Ed25519 seed. It reads the secret from the file, so the secret never appears on a command line where other users' `ps` could read it. A gateway test pins its answer for a known secret.
3. Bind that public key in Cloud's seed, under a reporter name of its own (not shared with another deployment), and wait until Cloud serves the binding.
4. Set `gateway.usage.enabled`, `gateway.cloud.usageUrl`, `gateway.cloud.location` and `gateway.usage.models`.
5. Re-render the allowlist in the deployment repository (the secret annotation and the settings are allowlist inputs).
6. Roll. Confirm that the key the gateway serves at `/usage-reporter-key`, read only through an attested connection (TEErminator verifying the deployment), is the one bound, and that `gateway_usage_send_failed_total{reason="unauthorized"}` does not rise.
7. Send one known test request with a key of a known org. Confirm that `gateway_usage_events_rejected_total{status="200"}` stays at zero, that no "the usage reports had refused requests" line is logged, and that the request appears in Cloud's usage under that key's org. Cloud refuses a request for good inside a `2xx` answer for a region it does not bill (`gateway.cloud.location`), an unpriced model or a closed hour, so without this check a deployment can pass every other check and bill nothing. Then stream a test request and close it after its first chunks: it must also appear, with its output tokens so far. That shows the backend reports usage in each chunk (`continuous_usage_stats`); behind one that reports usage only in its final frame, a stream closed before any choice finished is billed nothing.

Never take the key from `/usage-reporter-key` over plain TLS to the public name: whoever could answer for that name could substitute their key, and a bound key may report for any org.

Cloud's ingest must take at least the gateway's batches: up to 500 requests (about 125 KiB) a report; a lower body or batch cap makes the gateway halve repeatedly and drop single events on `413`. The gateway refuses to start without the reporter secret (it waits, then fails), with a short one ("the usage reporter secret needs at least 32 bytes"), or without `usageUrl` and `location`, and the chart refuses empty `gateway.usage.models` (a gateway started with no models refuses every request `usage_capacity`), so usage cannot be silently off. Once running it serves `/usage-reporter-key` (a bare PEM, no credential) even while Cloud answers `401` or is down. That route shares the public request limits; sustained traffic to it after the key is bound is not expected and can be rate-limited at the router.

- `gateway_usage_send_failed_total{reason="unauthorized"}` rising: Cloud has not bound the reporter key; read it with `GET /usage-reporter-key` on the gateway's public endpoint (the deployment's API hostname, through the C8s router, like inference; not the metrics port) and bind it ([api/product-usage.md](../../api/product-usage.md#the-reporter-key)).
- "the admin refused a usage event; dropped it" in cloud mode means Cloud refused a single event (the wording is kept for the log policy); "the usage reports had refused requests" means Cloud refused some requests in a `2xx` answer.
- "usage events were not delivered before shutdown": a pod stopped with events queued; they are lost (its pending gauge goes with it).
- A pod killed without its graceful shutdown (SIGKILL, eviction, a drain past `terminationGracePeriodSeconds`) loses its queued events without that line. So do not roll the gateway during a Cloud outage or while reports fail: wait until Cloud accepts reports again and `gateway_usage_events_pending` falls, then roll one replica at a time.
- `gateway_usage_send_failed_total{reason="unreadable_answer"}` rising: Cloud (or whatever answers for the usage host) gives `2xx` with a body that is not its answer; those batches are acknowledged and lost. Check that Cloud serves the usage host at `gateway.cloud.address`.
- To turn usage off on a deployment of listed orgs: set `gateway.usage.enabled: false`, re-render the allowlist, roll, then remove the Cloud binding. This also ends the check of credits: a gateway that reports no usage asks for none, so it serves orgs that are out of credits, and nobody is billed for their tokens. Do it only where something else pays for the endpoint, as its org does for its machines.
- `allOrgs` cannot run without usage, by design: the chart and the gateway refuse it. To stop its usage (a Cloud ingest incident, a suspected leak of the reporter secret), either scale the gateway down, which stops serving every org, or, in one change, set `allOrgs: false`, a non-empty `allowedOrgs` (the deployment then serves only those orgs' keys) and `gateway.usage.enabled: false`, re-render the allowlist and roll. Remove the Cloud binding last, once the roll is done and `gateway_usage_events_pending` is zero, so no queue is lost. For a leaked secret, remove the binding at once instead: Cloud then refuses the holder's reports, and the queued usage is lost.
- `gateway_usage_events_rejected_total` rising: Cloud refused single events (after halving) or requests in a `2xx` answer; those are lost, not retried.
- A new reporter secret is 32 or more bytes from a secure random generator (`openssl rand -hex 32`), never a chosen value: the public key is public, so a guessable secret can be found offline.
- Changing the reporter secret, `usageUrl` or `location` needs a roll (they are read at startup); binding a key or fixing where Cloud serves the usage host needs none.
- The queue holds 100,000 events per pod (about 25 MiB). It absorbs an outage of up to 100,000 requests per replica only if delivery (batches of 500, after up to 60 s of backoff) then catches up faster than new traffic arrives; otherwise the oldest events are dropped (`gateway_usage_events_dropped_total`). Queued requests whose hour Cloud has closed are refused for good (`gateway_usage_events_rejected_total{status="200"}`), however long the queue holds them.
- `gateway_usage_events_pending` growing, then `gateway_usage_events_dropped_total`: reports are not accepted; usage is lost once the queue is full.

## Revocation

A key revoked at Cloud is served for at most a minute (its kept answer, during a `429` too), extended to up to ten minutes only while Cloud gives no answer for a reason other than a `429` (which a caller can cause), and never past the `expiresAt` Cloud returned. A faster stop needs a gateway roll (the cache is in memory).
