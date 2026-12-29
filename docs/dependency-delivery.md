# Controlled dependency delivery

This repository maintains Bombay's verified TLS-only Zenoh dependency copies.
The unmodified source base is upstream Zenoh 1.10.1, commit
`1211779c3647f5a96713dade452c546a07823580`. Its complete Git ancestry is retained.
The configuration dependency source commits, original manifests and archive
checksums are recorded in [configuration source custody](../dependencies/configuration-source.md).
Original copyright notices and dual-license texts remain unchanged, including
inherited whitespace in the copied license files.

The controlled correction removes certificate authority roots and PEM credentials:
each session supplies its own TLS 1.3 configurations, certificate verifiers and peer
identity check. The configuration generator moves nested fields with standard
Rust and Syn APIs instead of its original unsafe replacement; its existing
initializer now uses field shorthand. Standard Cargo aliases retain the original
Rust library names. No verifier, codec, actor model or runtime was introduced. Supported Cargo options and the application deployment obligations
are described in the [supported profile](../zenoh/README.md).

## Verification contract

The stable compiler and Nix inputs match Bombay's pinned verification environment:
Rust/Cargo 1.99.0 and the unchanged upstream Bombay `flake.lock`. The dedicated
Miri shell uses the same pinned nightly 2026-06-15 and manifest checksum.
Run Rust commands through these shells:

```sh
nix develop -c bash ci/verify-release.sh
nix develop .#miri -c cargo miri test --locked -p bombay-validated-struct-macros --test structure
```

The required GitHub check is **Controlled TLS dependencies**. It exercises:

- Programmatic TLS 1.3 link tests in debug and optimized builds.
- The actual mutual-TLS owning connection/retirement test in both builds.
- The generator's real shared syntax implementation and its Miri integration target.
- Strict library checks for all nine owners, the retained maintainer feature combinations,
  the affected transport test, and a separate public consumer in both builds.
- Actual verified archives for all nine packages, including a source/license/provenance
  auditor with intended dependency-identity and excluded-feature inversions.

The independent consumer has its own locked workspace and uses ordinary Rust
library aliases. Relative source paths permit CI compilation before publication;
this consumer is not evidence of a successful crates.io installation. Cargo's
package verification tests the complete unpublished cohort through its temporary
registry. The resulting archives have only registry dependency requirements.

These checks certify the bounded corrections and selected dependency profile.
They do not certify every inherited upstream API or execute Bombay's remote-actor
acceptance suite. In particular, actual actor integration, Linux subprocess
campaigns, application identity, authorization, replay protection and resource
bounds remain governed by Bombay's static remote actor PRD. The inherited
nested-runtime panic test is not accepted as a client-certificate rejection witness.
The separate corrected-graph healthy/refusal campaign remains recorded in that PRD.

## Incoming TLS successor

The selected `tls-ingress-successor` source prepares four new packages in Cargo's
dependency order: TLS link, link and transport `1.10.4`, then Zenoh `1.10.10`.
Config/plugin `1.10.2`, link commons `1.10.2` and validated structs/macros `2.2.0`
remain immutable registry dependencies. The archive verifier retains all nine
owners, 29 transitive checksum edges and exact license/source/VCS custody.
New manifests and archive locks must omit the retired `tls-listener` dependency.

`tls-ingress-cohort` checks actual candidate archives before publication; the
ordinary registry profile uses published dependencies. Neither local candidate
paths nor a successful dry run establish registry availability. Every new source
requires its own native debug/optimized checks, supported feature profiles,
compiler-floor, Miri, packaged query/config checks and required CI before merge.
Historical release selections retain their original version maps and refuse a
conflicting current source. The original partial-release resume remains unchanged.

## Receive-budget successor

`receive-budget-successor` verifies Config and plugin trait `1.10.3`, TLS link,
link and transport `1.10.5`, and SDK `1.10.11` in Cargo's dependency order.
All five dependent manifests pin the candidate Config archive. The
`receive-budget-cohort` uses the existing checksums and source revisions for
link commons `1.10.2` and both validated-struct `2.2.0` packages.

The source gate exercises allocation refusal, buffer release after TLS close,
and startup refusal for the incompatible low-latency profile. The package gate
checks the complete six-archive build, Rustls floor, retired-listener denial,
and isolated query consumers with the exact locks. Historical release
selections retain their own version maps and independently verified archives.

## TLS connection lifetime successor

`tls-lifetime-successor` verifies Config and plugin trait `1.10.4`,
TLS link, link and transport `1.10.6`, and SDK `1.10.12`. Its
`tls-lifetime-cohort` uses the same immutable link commons and
validated-struct archives as the receive-budget release. Source checks
verify both Session cases and the TLS stream ownership case in both profiles.

## TLS transmit retirement successor

`tls-transmit-successor` verifies transport `1.10.7` and SDK `1.10.13`
in that order. Other controlled dependencies use their existing published
checksums. `tls-transmit-cohort` tests the extracted SDK against the audited
transport candidate. The source gate verifies that a retained producer
holds the original TLS slot through close and releases it once.

## TLS listener retirement successor

`tls-listener-successor` verifies link commons `1.10.3`, TLS link and link
`1.10.7`, transport `1.10.8`, and SDK `1.10.14` in dependency order. Config and
plugin trait remain at `1.10.4`. `tls-listener-cohort` tests the extracted SDK
with the four exact audited dependency archives. The source gate checks
retirement of the registered accept loop through the bound socket in both
profiles, retaining the original accept-loop result.

## TLS credential file successor

`tls-credential-successor` verifies Config and plugin trait `1.10.5`,
TLS link and link `1.10.8`, transport `1.10.9`, and SDK `1.10.15`.
Link commons `1.10.3` uses its verified published archive.
`tls-credential-cohort` uses the six audited candidates and the three
immutable dependencies. Both TLS owner profiles verify exact-limit
file loading and the first excess byte, with omission preserving the
original behavior.

## Matching listener successor

`matching-successor` verifies SDK `1.10.16` against the existing eight
published support archives. `matching-cohort` tests the extracted SDK
with its registry dependency graph. The source gate exercises bounded
refresh work and callback shutdown in both build profiles.

## Session startup successor

`session-startup-successor` qualifies TLS link and link `1.11.0`, transport
`1.10.10`, and SDK `1.11.0` against the five immutable dependencies from `matching-successor`.
`session-startup-cohort` runs the native startup tests from the audited SDK
archive using the audited transport. The separate `matching-successor`
selection retains the original SDK and transport versions and checksums.

## Endpoint reprobe successor

`endpoint-reprobe-successor` qualifies SDK `1.12.0` against the eight
existing published support archives from `session-startup-successor`.
`endpoint-reprobe-cohort` exercises the extracted SDK archive against its
registry dependency graph alongside the runtime endpoint reprobe and
connect-endpoint update tests.

## Response final and topic revocation successor

`response-final-and-topic-revocation-successor` verifies Config and plugin
trait `1.10.6`, TLS link and link `1.11.1`, transport `1.10.11`, and SDK `1.13.0`
in dependency order. The queue ceiling belongs to Config, so every owner that
pins Config exactly is repackaged. Link commons `1.10.3` and both
validated-struct `2.2.0` packages use their verified published archives.
`response-final-and-topic-revocation-cohort` tests the extracted SDK with the
five audited dependency candidates and the packaged Config queue bounds. The
source gate exercises query completion under Drop and BlockFirst congestion
and per-peer key expression revocation in both build profiles.

## Query slot and router close successor

`query-slot-and-router-close-successor` verifies Config and plugin trait `1.10.7`,
TLS link and link `1.11.2`, transport `1.10.12`, and SDK `1.13.1` in dependency
order. The Config archive changes only its `queries_max_retained` documentation,
and every owner that pins Config exactly is repackaged. Link commons `1.10.3` and
both validated-struct `2.2.0` packages use their verified published archives.
`query-slot-and-router-close-cohort` tests the extracted SDK with the five audited
dependency candidates, including query capacity after the final response and a link
that closes after its runtime.

## Programmatic TLS and link authorizer successor

`programmatic-tls-and-link-authorizer-successor` verifies link commons `1.10.4`,
TLS link and link `1.11.3`, transport `1.10.13`, and SDK `1.14.0` in dependency
order. Config and plugin trait `1.10.7` and both validated-struct `2.2.0`
packages use their verified published archives.
`programmatic-tls-and-link-authorizer-cohort` tests the extracted SDK with the
four audited dependency candidates, per-session programmatic TLS 1.3 peer
identities, inbound link frame authorization, and the immutable Config corpus.

## Review, merge and publication

The controlled repository starts `main` at the exact upstream base. Corrections
and this repository's own verification infrastructure are separately reviewable
commits in a pull request. Replace the upstream workflow suite rather than run
its unsupported transport matrix, official-package release jobs, mutable tooling
or Eclipse release services. Require **Controlled TLS dependencies** before merge,
retain independent correction review, and record the actual PR, successful check
and merge commit. A local package build or open PR does not establish delivery.

Publication is manual after review and passing required CI. Authenticate using
publishing authority scoped to these packages; no registry credentials are stored
in this source repository. First confirm that the selected package versions remain
available. The initial cohort used this dependency order, allowing the registry to expose
each version before publishing a dependent:

1. `bombay-validated-struct-macros` 2.2.0.
2. `bombay-validated-struct` 2.2.0 and `bombay-zenoh-link-commons` 1.10.1.
3. `bombay-zenoh-config` 1.10.1.
4. `bombay-zenoh-link-tls` and `bombay-zenoh-plugin-trait` 1.10.1.
5. `bombay-zenoh-link` 1.10.1.
6. `bombay-zenoh-transport` 1.10.1.
7. `bombay-zenoh` 1.10.1.

The initial workflow prepared all nine candidates with the selected
`json_get,json5` graph. Successor operations prepare their exact selected cohort. It audits their exact source revision,
normalized manifests and all 29 corrected archived lock checksums. Publication
uses one standard Cargo multi-package invocation; Cargo owns dependency ordering
and registry visibility waits. A private credential executable uses the owning
`cargo-credential` 0.4.11 SDK. Its registry-specific configuration excludes other
credential providers, and each publication receives an uncached credential only
after the actual retained tarball digest matches the audited cohort. The SDK owns
all credential IPC; this executable defines no upload or authentication format.

Do not bypass package verification or publish from an unreviewed revision.
Record the published archive checksum and source commit for every package.
Then verify a clean application installation from crates.io with no path, Git,
workspace or `[patch]` overrides, including the supported aliases, source-custody
assertions and selected feature denials. Package availability alone does not prove
that a normal Bombay installation uses the corrected graph.

At preparation on 2026-10-10, all nine package identities returned crates.io 404.
The authenticated GitHub user can administer the organization. No local publishing
credential is configured, but the existing organization-wide
`CARGO_REGISTRY_SECRET` is available to the separately reviewed manual release
workflow. Its presence does not prove its publishing scope. The `verify` operation
checks exact current main, required successful CI and actual package archives;
it does not claim to authenticate the token. Ordinary Cargo/crates.io verifies
actual authority for the exact package before registry writes during the explicitly
selected `publish` operation. Authentication or scope refusal stops subsequent
publication without bypassing the owning registry checks. Before and after registry
receipts retain every established uploaded prefix, including a later refusal.
Cargo rejects already registered selected versions rather than silently skipping
them. A partial-cohort retry therefore needs a separately prepared, reviewed
selection preserving the original audited artifacts; the release is not atomic.
Those preparation facts describe the initial cohort. Subsequent published cohorts
are recorded in the repository README; the incoming TLS successor remains a
candidate until its own publication and registry-only verification pass.
