# Bombay-maintained Zenoh transport dependency

This controlled copy is based on Eclipse Zenoh 1.10.1, upstream revision
`1211779c3647f5a96713dade452c546a07823580`. It preserves the original Rust library
name `zenoh`, upstream attribution and the `EPL-2.0 OR Apache-2.0` license.
Exact provenance is included in the package's `package.metadata.bombay` fields.

The supported runtime profile is TLS only, enabled by default. Core
publish/subscribe, query/reply, key expressions, ordinary logging and the
existing session API remain available. Other transports, SHM, compression,
multiple links, separate password/RSA authentication, plugins, statistics and
additional task tracing are excluded Cargo options.

Published SDK `1.11.0` adds `zenoh::open(config).start()` for a caller that must
remain responsive during startup. Keep the returned `SessionOpening` and
await it for the session or native error. To stop, call `cancel()` and
await the same opening. A cancellation result means teardown has joined.
A session that already opened is returned to its owner. Dropping an
unclaimed opening leaves cleanup running on the SDK executor. Existing
`.await` and `.wait()` calls keep their synchronous behavior.

Published SDK `1.12.0` adds unstable `Session::reprobe_preferred_endpoints`
and `Session::update_connect_endpoints` for client endpoint fail-back and
retargeting without changing `ZenohId`. Dependency versions stay unchanged.

Published SDK `1.13.0` never discards `ResponseFinal` under congestion: it waits
up to `wait_before_close`, like any blocking message. Queries, replies and
publications keep their configured congestion control. The maximum
`transport/link/tx/queue/size` per priority rises from 16 to 64 batches; the
defaults are unchanged. Unstable `Session::revoke_peer_key_expr` and
`Session::clear_peer_key_expr_revocation` withhold and resume publications to a
directly connected peer without closing its transport. The release pairs the SDK
with Config and plugin trait `1.10.6`, TLS link and link `1.11.1`, and transport
`1.10.11`.

Published SDK `1.13.1` returns the `queries_max_retained` capacity of an ended
query without waiting for its timeout task, and a link that closes during or after
`Session` shutdown no longer panics in the released routing tables. The public API
is unchanged. The release pairs the SDK with Config and plugin trait `1.10.7`, TLS
link and link `1.11.2`, and transport `1.10.12`.

Candidate SDK `1.14.0` replaces PEM credentials and certificate authority roots
with per-session programmatic TLS 1.3 (`OpenBuilder::with_programmatic_tls`) and
inbound link frame authorization (`OpenBuilder::with_link_authorizer` and
`BombayLinkAuthorizer`) over each peer's `VerifiedLinkIdentity`, and adds
`Session::bound_locators`. The release pairs the SDK with link commons `1.10.4`,
TLS link and link `1.11.3`, and transport `1.10.13`; Config and plugin trait stay
at `1.10.7`.

The existing `internal`, `internal_config`, `unstable` and `test` flags are
retained maintainer interfaces. Cargo consumers can enable them, but they are
unsupported for ordinary Bombay applications.

TLS links trust no certificate authority and load no PEM file. The session owner
passes a `zenoh::link::ProgrammaticTlsConfig` to `with_programmatic_tls`: the rustls
configuration of each side, and the function that turns a peer's certificates into a
`VerifiedLinkIdentity`. A `tls/` endpoint is refused without it, as are the
`root_ca_certificate`, `listen_*`, `connect_*` credential options and
`use_public_pki: true`. Only TLS 1.3 is accepted and both sides must present a
certificate. `with_link_authorizer` additionally filters inbound messages by that
identity.

Bombay's approved deployment requires explicit TLS connection/listen addresses with
multicast and gossip discovery disabled. Enabling the transport feature alone does
not configure those deployment requirements. Actor admission and the issuing of
identities belong to the Bombay integration.

The currently verified published dependency spelling is:

```toml
zenoh = { package = "bombay-zenoh", version = "=1.10.9", default-features = false, features = ["transport_tls"] }
```

Local package verification is a release rehearsal; it does not establish
registry availability. The original upstream project's website and API
references describe its wider profile: [Eclipse Zenoh](https://zenoh.io/) and
[upstream source at the selected revision](https://github.com/eclipse-zenoh/zenoh/tree/1211779c3647f5a96713dade452c546a07823580).
The controlled source and package-release history belong to
[devrandom-labs/bombay-zenoh](https://github.com/devrandom-labs/bombay-zenoh).

Published `1.10.9` requires Rustls `0.23.46` in both owning TLS dependencies.
Its exact cohort includes link commons `1.10.2`, TLS link/link/transport `1.10.3`,
Config/plugin `1.10.2` and both validated-struct `2.2.0` archives.

Published `1.10.10` delivers TLS stream ownership, sequential incoming
handshake and bounded accepted-link queue corrections through TLS link, link and
transport `1.10.4`. It removes the unused listener dependency. The five remaining
controlled archives keep their exact published bytes and source revisions.
Published `1.10.11` adds an optional byte ceiling for established universal
unicast receive backing. `Session::info()` exposes charged bytes and the
allocation refusal count when the limit is configured. The release pairs the
SDK with Config and plugin trait `1.10.3` and TLS link, link and transport
`1.10.5`. Its compiler floor is Rust `1.88.0`.

Published `1.10.12` adds `transport/link/tls/max_connections` for each
native Session. An opening connection holds its slot throughout setup and
until its original stream is released. Its exact Config and plugin trait
versions are `1.10.4`. TLS link, link and transport are `1.10.6`.

SDK `1.10.13` changes only the controlled transport dependency, to
`1.10.7`. An outstanding transmit queue retains its original TLS slot
through close. The settings and public SDK API are unchanged.

Published `1.10.14` selects link commons `1.10.3`, TLS link and link
`1.10.7`, and transport `1.10.8`. TLS listener retirement uses the registered
bound socket and awaits the original accept loop. The SDK API is unchanged.

Published `1.10.15` supports an optional positive
`transport/link/tls/max_credential_file_bytes` limit for each configured
TLS credential file. The TLS loader checks the size before PEM parsing.
If the setting is omitted, file loading retains its previous behavior.

Candidate `1.10.16` bounds refresh work to one task and one pending signal
per matching listener. Each refresh reads the current matching status.
Retiring the listener closes that signal before releasing its callback.

Published `1.10.2` corrects resource registration for valid leading UTF-8 path
chunks. Published `1.10.3` retires finalized/disconnected native interest resources
after their last owner releases them; live shared owners retain those resources.
Published `1.10.4` preserves accepted query consumers at session identifier
exhaustion; `1.10.5` verifies that owning regression from the packaged source
with default TLS alone. Published `1.10.6` retires completed query timeout owners.

Published `1.10.7` additionally issues each routed query identifier at most
once during its existing face lifetime. Exhaustion preserves earlier consumers
and omits the exhausted route; BestMatching retains its first complete target
without failover. Native query FINAL is stream completion, not protected actor
refusal or proof of nonexecution. The eight controlled dependencies stay at their
existing published versions. Its required review/CI, registry publication and clean consumer verification
have passed. These corrections do not establish global
memory/task quotas, remote processing, router recovery or rollback after unwinds.

Published `1.10.8` uses configuration and four dependent support successors at
`1.10.2`; the other three support archives remain immutable. It adds the explicit
optional `queries_max_retained` setting for each Session. A nonzero value bounds
ordinary QueryState registrations until map state, timeout captures and active
native reply callbacks have all retired.
Separate liveliness queries are outside this count and remain unbounded.
Omission preserves unbounded compatibility; it provides no bounded-deployment
proof. The limit is fixed at Session creation, checked against Tokio's maximum
before allocation, and admission refuses immediately when capacity is unavailable.
SDK `1.13.1` and later do not count timeout captures: an ended query returns its
capacity once it left map state and its callbacks have returned and been dropped. Its
cancelled timeout task can wait for the Net runtime outside this count.
This is a retained-query count, not a byte, executor-allocation, router-global or
whole-memory bound. This count does not establish the broader remote-service resource requirements.
