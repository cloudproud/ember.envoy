# ember-envoy

Captures a service's requests from the Envoy in front of it, for services you cannot add an SDK or sensor to: a
vendor's image, a low-code platform, a language without an SDK. Envoy sends it a copy of each request and response
through [external processing](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter)
in shadow mode: it does not wait for an answer and keeps serving when ember-envoy is slow, stopped or unreachable.
The [Rust SDK](https://github.com/cloudproud/ember.rs) it embeds then seals the capture inside your network.

Prefer an SDK where you can use one: it also sees principals, spans and database calls.

- **Envoy Gateway**: [examples/envoy-gateway.yaml](examples/envoy-gateway.yaml) attaches it to one HTTPRoute.
- **No gateway yet**: [examples/envoy.yaml](examples/envoy.yaml) is a standalone Envoy in front of the service. That
  Envoy is then on the path of every request, so run replicas of it.

Run one ember-envoy per Ember service. The image, `ghcr.io/cloudproud/ember-envoy:v0.10.0`, is Linux x86-64.

## Configure

| Variable | Default | Meaning |
|---|---|---|
| `EMBER_ENVOY_ROUTES` | | Comma-separated path templates to capture; see below. |
| `EMBER_ENVOY_LISTEN` | `0.0.0.0:50051` | Where to accept Envoy's plaintext gRPC. |
| `EMBER_ENVOY_JA4_HEADER` | | The header in which Envoy gives the client's JA4 digest; see "Client fingerprint". |
| `EMBER_REDACT` | | Rules that name values to redact; see "Redact values". |
| `EMBER_IDENTITY_KEY`, or `EMBER_IDENTITY_KEY_FILE` | | Your secret HMAC key for client addresses, 32 to 1024 bytes. |
| `RUST_LOG` | `info` | The log filter. |

`EMBER_SERVICE`, `EMBER_KEY` or `EMBER_KEY_FILE`, `EMBER_API_URL` and `EMBER_TRUSTED_PROXIES` are those of the
[SDK](https://github.com/cloudproud/ember.rs#capture-requests); the service and a key are required. Set
`EMBER_TRUSTED_PROXIES` to the networks of the load balancers in front of Envoy, or their addresses count as the
clients'.

Envoy sends requests as it received them, credentials included, over plaintext gRPC. Keep that hop inside your
network and let only Envoy reach the port.

## Redact values

ember-envoy replaces passwords, tokens and other secret fields by `[redacted]` before it seals a request. Name what else
to redact:

```sh
EMBER_REDACT="query.*, !query.limit, header.referer, body.**.email, body.card.value"
```

A field called `value` is not secret by itself and stays, unless an object with a secret name holds it: name it by its
path, as above.

With an identity key, client addresses become keyed hashes and the headers that carry one are redacted. Ember never
receives the key. The [SDK](https://github.com/cloudproud/ember.rs#redact-values) describes the rules and the key.

An unusable identity key stops ember-envoy at startup. With invalid rules it logs an error and sends nothing. Envoy and
the service keep working either way.

These need your attention:

- **Requests without a route** are captured under their path, which is never redacted. Name a route for every path that
  can hold a secret or client data, such as `/reset/{token}`.
- **Envoy's spans** repeat some of the request. ember-envoy replaces the path and query in a span's `http.url` by the
  route, so rules for them need no second one. A rule for `header.user-agent` needs `span.user_agent` too, and tags you
  add to Envoy's tracing need rules by their own names: `span.NAME`.
- **Bodies without fields**, such as text and XML, are kept whole. The rule `body` removes bodies entirely.

## Routes

Ember learns a profile per method and route template. Envoy does not know the service's router, so name the routes:
`{name}` matches one path segment and `{*rest}` the remainder. A literal path wins over a wildcard.

- **With routes**, only requests that match one are captured. Add `*` to the list to capture the rest too, under their
  path: `/webhooks/paid,/orders/{id},*`. Prefer it over a route such as `/{*rest}`, which learns the rest as one
  operation and hides requests for paths that do not exist.
- **Without routes**, every request is captured under its path. Use this, or `*`, only when paths hold few distinct
  values.

Requests for paths that do not exist show who scans the service. Ember sees them only with `*` or without routes.

Give each thing you want learned separately its own literal route, such as one per webhook. One wildcard over all of
them learns them as a single operation. Templates are readable in Ember: put no secrets or client data in them.

Events follow Ember's operation standard 1.0 with full capture: an operation is the method and the named route, or the
request path without one.

## What Envoy must send

Both examples set these; keep them when you adapt your own configuration:

- shadow mode (`shadowMode`, or `observability_mode` in Envoy itself) and fail open. Without shadow mode every
  request waits for ember-envoy, which then lets it pass unchanged and logs a warning;
- request and response bodies as `Streamed`. Shadow mode sends no body in the buffered modes. The response body is
  only counted, never kept;
- the request attribute `source.address`, or events carry no client address.

## Client fingerprint

A scanner that changes its address often keeps its software. Each event therefore says what the client's software shows
of itself, and Ember compares keyed hashes of these values:

- **The user agent and the order of the headers**, without any setting. `host` is missing from the order, because Envoy
  moves it. Headers your Envoy configuration adds before ember-envoy count too, unless they start with `x-`.
- **The [JA4](https://github.com/FoxIO-LLC/ja4) digest of the TLS handshake**, when Envoy ends TLS and you set it up.

For JA4, Envoy 1.35 or Envoy Gateway 1.9 or newer computes the digest and writes it in a request header:

1. Envoy Gateway: apply the `ClientTrafficPolicy` at the end of [examples/envoy-gateway.yaml](examples/envoy-gateway.yaml).
   Envoy itself: uncomment the two JA4 lines in [examples/envoy.yaml](examples/envoy.yaml).
2. Then set `EMBER_ENVOY_JA4_HEADER=client-ja4`.

- **Do this on every listener** whose requests reach ember-envoy, also those without TLS. Envoy then overwrites what a
  client sends under that name. On a listener without it, a client can claim any digest.
- **Keep `ja4=` before the digest.** Envoy leaves a header alone when its new value would be empty, so without `ja4=` a
  client's own would pass where Envoy knows no digest.
- The service receives the header too.

Does a load balancer in front of Envoy end TLS? Then Envoy sees the load balancer's handshake, not the client's. If the
load balancer gives the bare digest in a header, name that in `EMBER_JA4_HEADER` instead. It counts only from
`EMBER_TRUSTED_PROXIES`.

To send no fingerprint, redact it, the user agent included: `EMBER_REDACT="fingerprint, header.user-agent"`. Add
`span.user_agent` when Envoy's spans go to ember-envoy.

## Join requests to traces

Envoy can start a span for each request, or continue the caller's trace, and pass it on to the service in
`traceparent`. Point its OpenTelemetry tracing at ember-envoy, on the same port, as both examples do. Each captured
request then carries the ids of Envoy's server span, and Ember learns that span under the request's route. Spans the
service itself sends to Ember under that `traceparent` belong to the same trace.

- Only spans of captured requests that matched one of `EMBER_ENVOY_ROUTES` are sent. All others are dropped, and so
  are those of Envoy's own calls, such as the one to ember-envoy.
- Envoy exports spans every 5 seconds. A captured request waits up to 10 seconds for its span inside ember-envoy, then
  is sent without it. Envoy and the service never wait.
- Run one replica. With more, a request and its span can reach different ones: the request is then sent without its
  span, and the span is dropped.
- Envoy exports no span for a request whose caller marked it as not sampled. Its `always_on` sampler (Envoy Gateway:
  `provider.openTelemetry.sampler.type: AlwaysOn`) exports one anyway.
- Tracing is a setting of the whole gateway: Envoy then sets `traceparent` on the requests of every route, and with
  `always_on` marks them all as sampled, even on routes whose spans it does not export. Services behind the same
  gateway that follow the caller's sampling then record more traces.

## What an event holds

[What gets sent](https://github.com/cloudproud/ember.rs#what-gets-sent) lists what an event holds. Headers are as
Envoy forwards them, so they include those it adds. The duration runs from the request's arrival at ember-envoy to the end
of the response. After a WebSocket upgrade nothing further is captured.

## Upgrade to v0.10.0

Events now hold the client's fingerprint and the request's duration. The platform must accept runtime v0.8.0 first. To keep
the fingerprint out, set the redaction rules under "Client fingerprint" before you upgrade.

## Development

`make lint test` runs clippy and the tests, some of them against a real Envoy in Docker (Linux only,
with `openssl`). Capture, masking and sealing are the
[Rust SDK](https://github.com/cloudproud/ember.rs)'s, pinned by its release tag in `Cargo.toml`: change them there,
release it and update the tag here.

Pushing a `vX.Y.Z` tag that matches the crate's version tests, publishes `ghcr.io/cloudproud/ember-envoy:vX.Y.Z` and
creates the GitHub release.
