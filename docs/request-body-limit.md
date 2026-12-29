# Request body limit for a 1M-token context

This document gives the request body limit for a deployment with a 1M-token
(1,048,576-token) context. It also shows each component that limits the
request body, and the steps to raise all of them.

Terms:

- MiB: mebibyte, 1,048,576 bytes.
- JSON: JavaScript Object Notation.
- C8s: the confidential Kubernetes platform that runs this framework.
- CVM: confidential virtual machine.

## Result

| Item | Value |
| --- | --- |
| Recommended `gateway.protection.maximumBodyBytes` for a 1M-token context | 33554432 (32 MiB) |
| Gateway ceiling (`MAXIMUM_BODY_BYTES_CEILING`) | 67108864 (64 MiB) |
| Chart default | 2097152 (2 MiB), not changed |
| Recommended `gateway.protection.bodyTimeoutSeconds` for 32 MiB | 60 |

## The limits in the request path

A request goes through these components in this order. The smallest limit
applies.

| Component | Limit | Where it is set |
| --- | --- | --- |
| C8s front door (router nginx) | 1 MiB by default | The worker launch file, `router.maxRequestBodyBytes` (`c8s worker new --router-max-request-body-bytes`). The cloud chart sets a fixed 1 MiB |
| Gateway | `gateway.protection.maximumBodyBytes`, 1024 to 67108864 | The chart. The gateway refuses to start outside this range |
| SGLang router | 512 MiB (`--max-payload-size` default) | Upstream default. The chart does not set it. No change is necessary |
| SGLang worker HTTP server | No body limit found | No change is necessary |

C8s v0.124.3 has these details (paths in the C8s repository):

- `internal/cmds/nodeservices/router.go:22-37`: the launch-file field and
  the 1 MiB default.
- `charts/lib/files/router-nginx/nginx.conf:361-365`: nginx includes the
  limit in the application location and streams the body.
- `charts/cloud/templates/router-helpers.tpl:25`: the cloud chart sets a
  fixed 1 MiB.
- `internal/routing/proxy.go:26`: the tunnel record limit is a fixed 8 MiB.

The launch commits the digest of the whole launch file. Thus a change to the
front-door limit needs a new launch file, its admission with
`c8s ta ha accept-node`, and a new launch of the worker VM. C8s issue
[confidential-dot-ai/confidential-kubernetes#1777](https://github.com/confidential-dot-ai/confidential-kubernetes/issues/1777)
asks for a change without a relaunch, a limit for each route, a cloud chart
value, and a decision on the tunnel limit.

## Calculation

A token is not a fixed number of bytes. The body size depends on the text,
the language, and how the client writes JSON.

| Content | Bytes for each token | 1,048,576 tokens |
| --- | --- | --- |
| English text, ASCII | about 4 | about 4 MiB |
| Source code, with JSON escapes for quotes and new lines | about 4 to 5 | about 5 MiB |
| Chinese, Japanese, or Korean text as UTF-8 (3 bytes for each character), about 1.5 characters for each token | about 4.5 | about 4.5 MiB |
| The same text as JSON `\uXXXX` escapes (6 bytes for each character). Python `json.dumps` does this by default | about 9 | about 9 MiB |
| Design point: escaped non-ASCII text at 2 characters for each token, or emoji as surrogate pairs (12 bytes) at 1 token each | 12 | 12 MiB |

Then:

1. The design point is 1,048,576 x 12 bytes = 12 MiB.
2. Chat messages and tool definitions add JSON structure. The tokenizer can
   also use more characters for each token than the average. A margin of 2
   gives 24 MiB.
3. We round up to a power of two: 32 MiB (33,554,432 bytes).

Assumptions and limits of this number:

- A body that is not realistic text can have more bytes for each token (for
  example, long runs of characters that JSON must escape). The gateway
  rejects such a body with 413. This is the correct result.
- Non-text media (images, audio, video and files) is rejected by the gateway
  with HTTP `400` (`unsupported_modality`). The 64 MiB ceiling leaves headroom
  for larger multi-part text payloads.
- SGLang counts the context in tokens after the body arrives. The body limit
  does not make the context limit larger.

## Memory

The C8s front door streams the body, so its memory does not increase.

The gateway reads the full body into memory, parses it as JSON, and sends
the body to the router. One budget, `gateway.protection.bodyMemoryBytes`,
bounds the memory of all bodies in progress together
(`services/gateway/src/request_body.rs`):

1. Before the read, a request reserves 4 x its `Content-Length`. When the
   budget does not have this space, the request waits up to
   `queueTimeoutSeconds`, then gets 429 `body_memory_capacity` with
   `Retry-After: 1`. A body without a declared length starts with 192 KiB.
   Its reservation grows with the bytes that arrive, to at most 4 x
   `maximumBodyBytes`. A growth does not wait: without space the request gets
   the same 429, and the connection closes.
2. After the read, the gateway counts the JSON items of the body and
   changes the reservation to the cost of the parse: 2 x the body, plus
   2 x the longest string with an escape, plus 96 bytes for each JSON item
   and 768 bytes for each object. It returns the excess, or takes the
   difference without a wait or gets 429. A body whose cost is more than
   the whole budget gets 413 `request_too_large`.
3. After the parse, the reservation is 1 x the body until the router sends
   the response headers. A non-streaming response sends its headers at the
   end, so this part stays for the whole request.

The budget must be at least 5 x `maximumBodyBytes` + 64 KiB, so that one
request of the largest body fits. The chart and the gateway refuse a
smaller budget.

The bodies of one API key together hold at most a share of the budget: half
of it, or 5 x `maximumBodyBytes` + 64 KiB when that is more. A request above
the share waits and gets 429 as in step 1. One body of the largest size always
fits in the share. A body with a larger parse cost (step 2) is accepted up to
the whole budget while its key has no other body in the budget. The share is
fixed; `perKeyConcurrency` does not change it.

Measured peak heap of one request through the gateway (a counting
allocator, the body in 64 KiB chunks with a `Content-Length`, the chat
route with a routing key):

| Body | Before this change | Now | Reserved after the read (cost) |
| --- | --- | --- | --- |
| 31 MiB of plain text in one message | 5.0 x | 2.0 x | 2.0 x |
| 29 MiB of source code (escapes `\n`, `\"`) | 4.5 x | 3.4 x | 3.8 x |
| 27 MiB of CJK text as `\uXXXX` escapes | 3.0 x | 2.1 x | 3.0 x |
| 31 MiB agent transcript (2 KiB tool results) | 3.2 x | 3.2 x | 4.5 x |
| 31 MiB of 80-byte chat messages | 8.2 x | 8.2 x | 13.5 x |
| 8 MiB array of `0` (not realistic) | 17 x | 17 x | 50 x |
| 8 MiB array of `{"a":"b"}` (not realistic) | 68 x | 68 x | 108 x |

The gateway no longer copies the first user message to make the routing
key, and it drops the read body before it writes the changed body. The
reservation is at least the measured peak for each body in the table.

Size the gateway memory as:

    gateway.resources.memory >= 256 MiB + bodyMemoryBytes

`docs/long-context-sizing.md` gives the budget for a number of concurrent
large requests.

## Time

`bodyTimeoutSeconds` (default 10, maximum 60) is the time to receive the
full body. A 32 MiB body in 10 seconds needs about 27 Mbit/s from the
client. Set `bodyTimeoutSeconds: 60` for a 1M-token context. At 60 seconds
the client needs about 4.5 Mbit/s.

The prefill of a 1M-token prompt and the wait in the worker queue come
before the first token. These gateway timeouts apply after the gateway sends
the body (`docs/long-context-sizing.md` section 6 sizes them):

| Value | Default | Maximum | Applies to |
| --- | --- | --- | --- |
| `upstreamTimeoutSeconds` | 14400 | 86400 | The whole request, its stream included |
| `firstTokenTimeoutSeconds` | 1800 | 14400 | From the router's response headers to the first body chunk. A stream's headers come when the worker takes the request; a non-streaming response's come with its whole body, so this value does not bound it. Size a long-context deployment with `docs/long-context-sizing.md` |
| `streamIdleTimeoutSeconds` | 60 | 300 | Each later chunk |
| `nonStreamTimeoutSeconds` | 3500 | below `c8s.frontDoorIdleTimeoutSeconds` | The whole of a non-streaming request (the smaller of it and `upstreamTimeoutSeconds`); then 504 `upstream_timeout`. At least `firstTokenTimeoutSeconds` |
| `streamKeepAliveSeconds` | 15 | 60 | The longest silence on a stream before the gateway sends an SSE comment |
| `streamHeaderWaitSeconds` | 5 | 60 | How long a stream waits for the router's response headers before the gateway answers 200 itself and sends keep-alives (0: wait for the router) |

`router.requestTimeoutSeconds` (default 14460) must be at least
`upstreamTimeoutSeconds`. In C8s v0.124.3 the front door nginx
(`proxy_read_timeout 3600s`) and the routing listener (`--backend-timeout`,
1 hour) end a request with no data for 1 hour. A stream gets an early 200 and keep-alive comments after
`streamHeaderWaitSeconds` (5 s) without router headers, so the router's own
queue is not silent either (with 0, that queue counts against the hour). A non-streaming request sends nothing before its whole body, so it must
finish within the hour: the gateway ends it at `nonStreamTimeoutSeconds` with
its own 504 before the front door does. `c8s.frontDoorIdleTimeoutSeconds`
must equal the front door's limit: raise both together.

These limits bound a slow but live router. A dead router — a crashed or
force-killed pod — is caught sooner: the gateway's router client runs HTTP/2
with a 10 s keep-alive ping, so a pod that stops answering fails an in-flight
request in about 10-20 s with a retryable 503 or 504 (or, for a stream already
at 200, the SSE `server_error` event), well before these timeouts. The gateway
reaches the router over cleartext HTTP/2 (h2c), so an `http://` router endpoint
must carry HTTP/2: the c8s mesh and the loopback workload-proxy hop are
transparent L4 forwarders, and an HTTP/1.1-only proxy on that hop would refuse
the connection.

## Oversize body: 413 with a lingering close

A request whose declared `Content-Length` is over `maximumBodyBytes` is
refused with 413 `request_too_large` before the gateway reads its body. If the
gateway then closed the connection while the client was still uploading, the
close would reset it (a TCP reset with request bytes unread), and the C8s front
door would serve its own bare `502 Bad Gateway` instead of the gateway's JSON
413.

To avoid that, the gateway drains first: it reads and discards the body, up to
the drain bound `min(2 x maximumBodyBytes, 64 MiB)` within `bodyTimeoutSeconds`,
then sends the 413 on the same connection. A body over that bound, a chunked
one, or one that does not finish within `bodyTimeoutSeconds` is left unread and
the response closes the connection, so a client cannot hold a connection open
longer than `bodyTimeoutSeconds`. A declared `Content-Length` over the 64 MiB
`MAXIMUM_BODY_BYTES_CEILING` is rejected by the gateway's `RequestBodyLimitLayer`
with a bare 413 before this handler runs, so it is never drained; that is why
the drain bound never exceeds 64 MiB.

The client gets this clean gateway 413 only when the front-door cap
(`router.maxRequestBodyBytes`) sits above `maximumBodyBytes` but within the
drain bound, that is `maximumBodyBytes < router.maxRequestBodyBytes <=
min(2 x maximumBodyBytes, 64 MiB)`. Then every oversize body the front door can
relay is within the drain bound. When the two caps are equal the front door
refuses an oversize body first with its own nginx 413 — also a clean 413, but
from the front door, not the gateway; a front-door cap below `maximumBodyBytes`
does the same. By default the caps are not in that range: the front-door cap is
1 MiB (fixed at 1 MiB in the cloud chart, see the limits table) while the chart
default `maximumBodyBytes` is 2 MiB, so the front door refuses first. A
front-door cap above the drain bound would let the front door relay a body the
gateway cannot drain, which closes the connection, so keep it within the range
above.

The drain streams the body frame by frame and drops each frame, so it holds at
most one frame and does not draw on `bodyMemoryBytes`. The gateway releases its
public-concurrency slots (global and per-address) before the drain, so a
drained oversize attempt holds no concurrency slot, only its one connection,
for at most `bodyTimeoutSeconds`. At most `globalRequestConcurrency` refusals
drain at once, counted apart from the public-concurrency slots; a refusal
with no drain slot free leaves the body unread and closes the connection. When
sizing concurrency and timeouts, count one held connection per draining
refusal for up to `bodyTimeoutSeconds`. The per-connection drain volume is
bounded by `min(2 x maximumBodyBytes, 64 MiB)`, at most 64 MiB, streamed and
dropped frame by frame.

## Steps for a 1M-token deployment

1. In the deployment values, set:

   ```yaml
   gateway:
     resources:
       memory: 9Gi
     protection:
       maximumBodyBytes: 33554432
       bodyTimeoutSeconds: 60
       # 64 large requests at the same time: 64 x 4 x 32 MiB.
       bodyMemoryBytes: 8589934592
   ```

   Also set the worker context length to 1,048,576 tokens, and size the
   concurrency from the GPUs (`docs/long-context-sizing.md`).
2. Write the worker launch file with
   `c8s worker new --router-max-request-body-bytes 33554432`. This needs a
   `c8s ta ha accept-node` admission and a new launch of the worker VM. Plan this with the
   operator. Until C8s#1777 is done, there is no other method.
3. Render the allowlist again. The gateway settings are environment, so the
   allowlist pins them.
4. Make sure that every value is set before you announce the context. In
   release v0.16.7 the chart value was 16 MiB, but the gateway ceiling was
   8 MiB. In v0.16.8 the gateway accepted 8 MiB, but the front door rejected
   bodies above 1 MiB.
5. Test with a body just below each limit and a body just above it. Expect
   200 and 413.

## Non-streaming response buffering on translated routes

`bodyMemoryBytes` budgets request bodies only. On translated routes
(`/v1/responses` and `/v1/messages`), a non-streaming upstream Chat Completions
JSON response is buffered up to `MAXIMUM_PENDING_BYTES` (16 MiB) while the
gateway translates reasoning, text, and tool items into the client wire format.
Streaming requests translate chunk-by-chunk and do not buffer the whole
response.
