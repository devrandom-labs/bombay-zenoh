#!/usr/bin/env bash
set -euo pipefail

PYTHONDONTWRITEBYTECODE=1 python3 ci/release_cohort_tests.py

# This entrypoint must run through the repository's pinned Nix development shell.
release_kind="${RELEASE_KIND:-programmatic-tls-and-link-authorizer-successor}"
release_packages=(
  bombay-validated-struct-macros bombay-validated-struct
  bombay-zenoh-link-commons bombay-zenoh-config bombay-zenoh-link-tls
  bombay-zenoh-plugin-trait bombay-zenoh-link bombay-zenoh-transport bombay-zenoh
)
package_arguments=()
for package in "${release_packages[@]}"; do
  package_arguments+=(-p "$package")
done

cargo fmt "${package_arguments[@]}" -- --check
cargo fmt --manifest-path ci/release-credential/Cargo.toml -- --check
for profile in debug release; do
  build_arguments=()
  if [[ "$profile" == release ]]; then
    build_arguments+=(--release)
  fi
  cargo test --manifest-path ci/release-credential/Cargo.toml --locked --jobs 2 "${build_arguments[@]}"
  cargo clippy --manifest-path ci/release-credential/Cargo.toml --locked --jobs 2 \
    "${build_arguments[@]}" --all-targets -- -D warnings
  cargo test --locked --jobs 2 "${build_arguments[@]}" \
    -p bombay-zenoh-link-tls --doc -- --test-threads=1
  cargo test --locked --jobs 2 "${build_arguments[@]}" \
    -p bombay-zenoh-link-tls -p bombay-zenoh-transport --all-targets \
    --no-default-features --features \
    bombay-zenoh-transport/transport_tls,bombay-zenoh-transport/test -- --test-threads=1
  cargo test --locked --jobs 2 "${build_arguments[@]}" \
    -p bombay-validated-struct-macros --lib --test structure
  cargo test --locked --jobs 2 "${build_arguments[@]}" \
    -p bombay-zenoh-transport --test unicast_openclose \
    --no-default-features --features transport_tls,test \
    openclose_tls_only -- --exact
  cargo clippy --locked --jobs 2 "${build_arguments[@]}" \
    -p bombay-zenoh-link-tls -p bombay-zenoh-transport --all-targets \
    --no-default-features --features \
    bombay-zenoh-transport/transport_tls,bombay-zenoh-transport/test -- -D warnings
  cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
    --no-default-features --features transport_tls \
    net::tests::tables::declarations_outside_acl_retain_resources -- --ignored --exact --nocapture
  cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
    --no-default-features --features transport_tls \
    api::session::query_identifiers::accepted_queries_keep_their_reply_consumer_at_identifier_exhaustion -- --exact
  cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
    --no-default-features --features transport_tls api::session::query_retirement:: -- --nocapture
  router_close_output=$(cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
    --no-default-features --features transport_tls \
    net::routing::hat::router::retirement::link_closed_after_runtime_close_leaves_the_released_tables_alone -- --exact)
  printf '%s\n' "$router_close_output"
  [[ "$router_close_output" == *'test net::routing::hat::router::retirement::link_closed_after_runtime_close_leaves_the_released_tables_alone ... ok'* ]]
  [[ "$router_close_output" == *'test result: ok. 1 passed; 0 failed; 0 ignored;'* ]]
  if [[ "$release_kind" == programmatic-tls-and-link-authorizer-successor ]]; then
    cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
      --no-default-features --features transport_tls,unstable api::link_authorizer::
    cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh \
      --test link_authorizer --test programmatic_tls \
      --no-default-features --features transport_tls,unstable
  fi
  if [[ "$release_kind" == response-final-and-topic-revocation-successor ||
        "$release_kind" == query-slot-and-router-close-successor ||
        "$release_kind" == programmatic-tls-and-link-authorizer-successor ]]; then
    response_final_output=$(cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
      --no-default-features --features transport_tls,unstable \
      tests::response_final:: -- --test-threads=1)
    printf '%s\n' "$response_final_output"
    [[ "$response_final_output" == *'test tests::response_final::congested_drop_queries_complete_without_timing_out ... ok'* ]]
    [[ "$response_final_output" == *'test tests::response_final::congested_block_first_queries_complete_without_timing_out ... ok'* ]]
    [[ "$response_final_output" == *'test result: ok. 2 passed; 0 failed; 0 ignored;'* ]]
    revocation_output=$(cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
      --no-default-features --features transport_tls,unstable \
      tests::peer_revocation:: -- --test-threads=1)
    printf '%s\n' "$revocation_output"
    [[ "$revocation_output" == *'test tests::peer_revocation::router_withholds_only_the_revoked_key_from_the_revoked_peer ... ok'* ]]
    [[ "$revocation_output" == *'test tests::peer_revocation::publisher_revocation_matches_by_intersection_and_survives_reconnection ... ok'* ]]
    [[ "$revocation_output" == *'test tests::peer_revocation::revocation_is_relative_to_the_session_namespace ... ok'* ]]
    [[ "$revocation_output" == *'test result: ok. 3 passed; 0 failed; 0 ignored;'* ]]
  fi
  if [[ "$release_kind" == endpoint-reprobe-successor ||
        "$release_kind" == response-final-and-topic-revocation-successor ||
        "$release_kind" == query-slot-and-router-close-successor ||
        "$release_kind" == programmatic-tls-and-link-authorizer-successor ]]; then
    reprobe_output=$(cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
      --no-default-features --features transport_tls,unstable \
      net::runtime::orchestrator::tests::client_reprobes_higher_priority_endpoint_and_updates_endpoints_preserving_zid -- --exact)
    printf '%s\n' "$reprobe_output"
    [[ "$reprobe_output" == *'test net::runtime::orchestrator::tests::client_reprobes_higher_priority_endpoint_and_updates_endpoints_preserving_zid ... ok'* ]]
    [[ "$reprobe_output" == *'test result: ok. 1 passed; 0 failed; 0 ignored;'* ]]
  fi
  if [[ "$release_kind" == session-startup-successor || "$release_kind" == endpoint-reprobe-successor ||
        "$release_kind" == response-final-and-topic-revocation-successor ||
        "$release_kind" == query-slot-and-router-close-successor ||
        "$release_kind" == programmatic-tls-and-link-authorizer-successor ]]; then
    startup_output=$(cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
      --no-default-features --features transport_tls api::builders::session::startup::)
    printf '%s\n' "$startup_output"
    [[ "$startup_output" == *'test result: ok. 9 passed; 0 failed; 0 ignored;'* ]]
  fi
  if [[ "$release_kind" == matching-successor || "$release_kind" == session-startup-successor ||
        "$release_kind" == endpoint-reprobe-successor ||
        "$release_kind" == response-final-and-topic-revocation-successor ||
        "$release_kind" == query-slot-and-router-close-successor ||
        "$release_kind" == programmatic-tls-and-link-authorizer-successor ]]; then
    matching_status=0
    matching_output=$(cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
      --no-default-features --features transport_tls \
      api::session::matching_capacity:: -- --test-threads=1) || matching_status=$?
    printf '%s\n' "$matching_output"
    [[ "$matching_status" == 0 ]]
    [[ "$matching_output" == *'test api::session::matching_capacity::matching_changes_share_one_pending_observation ... ok'* ]]
    [[ "$matching_output" == *'test api::session::matching_capacity::retiring_idle_matching_listener_allows_session_close_from_callback_drop ... ok'* ]]
    [[ "$matching_output" == *'test result: ok. 2 passed; 0 failed; 0 ignored;'* ]]
  fi
  if [[ "$release_kind" == receive-budget-successor || "$release_kind" == tls-lifetime-successor ||
        "$release_kind" == tls-transmit-successor || "$release_kind" == tls-listener-successor ||
        "$release_kind" == tls-credential-successor || "$release_kind" == matching-successor ||
        "$release_kind" == session-startup-successor || "$release_kind" == endpoint-reprobe-successor ||
        "$release_kind" == response-final-and-topic-revocation-successor ||
        "$release_kind" == query-slot-and-router-close-successor ||
        "$release_kind" == programmatic-tls-and-link-authorizer-successor ]]; then
    receive_budget_status=0
    receive_budget_output=$(cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
      --no-default-features --features transport_tls,unstable \
      api::session::unicast_receive_budget:: -- --test-threads=1) || receive_budget_status=$?
    printf '%s\n' "$receive_budget_output"
    [[ "$receive_budget_status" == 0 ]]
    [[ "$receive_budget_output" == *'test api::session::unicast_receive_budget::tls_receive_backing_stays_charged_until_the_last_owner_releases_it ... ok'* ]]
    [[ "$receive_budget_output" == *'test api::session::unicast_receive_budget::tls_receive_budget_refuses_unsupported_transport_mode ... ok'* ]]
    [[ "$receive_budget_output" == *'test result: ok. 2 passed; 0 failed; 0 ignored;'* ]]
  fi
  if [[ "$release_kind" == tls-lifetime-successor || "$release_kind" == tls-transmit-successor ||
        "$release_kind" == tls-listener-successor || "$release_kind" == tls-credential-successor ||
        "$release_kind" == matching-successor || "$release_kind" == session-startup-successor ||
        "$release_kind" == endpoint-reprobe-successor ||
        "$release_kind" == response-final-and-topic-revocation-successor ||
        "$release_kind" == query-slot-and-router-close-successor ||
        "$release_kind" == programmatic-tls-and-link-authorizer-successor ]]; then
    tls_connections_status=0
    tls_connections_output=$(cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
      --no-default-features --features transport_tls,unstable \
      api::session::tls_connections:: -- --test-threads=1) || tls_connections_status=$?
    printf '%s\n' "$tls_connections_output"
    [[ "$tls_connections_status" == 0 ]]
    [[ "$tls_connections_output" == *'test api::session::tls_connections::tls_connection_capacity_preserves_the_connected_peer ... ok'* ]]
    [[ "$tls_connections_output" == *'test api::session::tls_connections::oversized_tls_connection_limit_refuses_startup ... ok'* ]]
    [[ "$tls_connections_output" == *'test result: ok. 2 passed; 0 failed; 0 ignored;'* ]]
  fi
  cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
    --no-default-features --features transport_tls \
    net::tests::tables::leading_utf8_chunks_preserve_registered_resources -- --exact
  cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
    --no-default-features --features transport_tls,test \
    net::tests::regions::interest -- --test-threads=1
  cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
    --no-default-features --features transport_tls,test \
    net::tests::regions::forwarding::routed_queries_keep_their_original_consumers_at_identifier_exhaustion -- --exact --nocapture
  cargo test --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib \
    --no-default-features --features transport_tls,test \
    net::tests::regions::forwarding::routed_queries_issue_the_last_identifier_once_and_preserve_target_selection -- --exact --nocapture
  cargo clippy --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib --tests \
    --no-default-features --features transport_tls,unstable -- -D warnings
  cargo clippy --locked --jobs 2 "${build_arguments[@]}" -p bombay-zenoh --lib --tests \
    --no-default-features --features transport_tls,test -- -D warnings
  cargo clippy --locked --jobs 2 "${build_arguments[@]}" \
    -p bombay-zenoh --lib --tests --no-default-features --features transport_tls -- -D warnings
  cargo clippy --locked --jobs 2 "${build_arguments[@]}" \
    "${package_arguments[@]}" --lib --features json_get,json5 -- -D warnings
  for features in transport_tls transport_tls,internal transport_tls,unstable \
      transport_tls,test transport_tls,internal,unstable,test; do
    cargo clippy --locked --jobs 2 "${build_arguments[@]}" \
      -p bombay-zenoh --lib --no-default-features --features "$features" -- -D warnings
  done
  for features in '' maintainer maintainer_macros; do
    cargo clippy --manifest-path ci/configuration-consumer/Cargo.toml \
      --locked --jobs 2 "${build_arguments[@]}" --all-targets --features "$features" -- -D warnings
    cargo run --manifest-path ci/configuration-consumer/Cargo.toml \
      --locked --jobs 2 "${build_arguments[@]}" --features "$features"
  done
done

case "$release_kind" in
  configuration-successor)
    successor_packages=(bombay-zenoh-config bombay-zenoh-link-tls
      bombay-zenoh-plugin-trait bombay-zenoh-link bombay-zenoh-transport bombay-zenoh)
    source_profile=configuration-cohort ;;
  tls-security-successor)
    successor_packages=(bombay-zenoh-link-commons bombay-zenoh-link-tls
      bombay-zenoh-link bombay-zenoh-transport bombay-zenoh)
    source_profile=tls-security-cohort ;;
  tls-ingress-successor)
    successor_packages=(bombay-zenoh-link-tls bombay-zenoh-link bombay-zenoh-transport bombay-zenoh)
    source_profile=tls-ingress-cohort ;;
  receive-budget-successor)
    successor_packages=(bombay-zenoh-config bombay-zenoh-link-tls
      bombay-zenoh-plugin-trait bombay-zenoh-link bombay-zenoh-transport bombay-zenoh)
    source_profile=receive-budget-cohort ;;
  tls-lifetime-successor)
    successor_packages=(bombay-zenoh-config bombay-zenoh-link-tls
      bombay-zenoh-plugin-trait bombay-zenoh-link bombay-zenoh-transport bombay-zenoh)
    source_profile=tls-lifetime-cohort ;;
  tls-transmit-successor)
    successor_packages=(bombay-zenoh-transport bombay-zenoh)
    source_profile=tls-transmit-cohort ;;
  tls-listener-successor)
    successor_packages=(bombay-zenoh-link-commons bombay-zenoh-link-tls
      bombay-zenoh-link bombay-zenoh-transport bombay-zenoh)
    source_profile=tls-listener-cohort ;;
  tls-credential-successor)
    successor_packages=(bombay-zenoh-config bombay-zenoh-link-tls
      bombay-zenoh-plugin-trait bombay-zenoh-link bombay-zenoh-transport bombay-zenoh)
    source_profile=tls-credential-cohort ;;
  session-startup-successor)
    successor_packages=(bombay-zenoh-link-tls bombay-zenoh-link bombay-zenoh-transport bombay-zenoh)
    source_profile=session-startup-cohort ;;
  endpoint-reprobe-successor)
    successor_packages=(bombay-zenoh)
    source_profile=endpoint-reprobe-cohort ;;
  response-final-and-topic-revocation-successor)
    successor_packages=(bombay-zenoh-config bombay-zenoh-link-tls
      bombay-zenoh-plugin-trait bombay-zenoh-link bombay-zenoh-transport bombay-zenoh)
    source_profile=response-final-and-topic-revocation-cohort ;;
  query-slot-and-router-close-successor)
    successor_packages=(bombay-zenoh-config bombay-zenoh-link-tls
      bombay-zenoh-plugin-trait bombay-zenoh-link bombay-zenoh-transport bombay-zenoh)
    source_profile=query-slot-and-router-close-cohort ;;
  programmatic-tls-and-link-authorizer-successor)
    successor_packages=(bombay-zenoh-link-commons bombay-zenoh-link-tls
      bombay-zenoh-link bombay-zenoh-transport bombay-zenoh)
    source_profile=programmatic-tls-and-link-authorizer-cohort ;;
  matching-successor)
    successor_packages=(bombay-zenoh)
    source_profile=matching-cohort ;;
  *) printf 'Unknown verification cohort\n' >&2; exit 1 ;;
esac
successor_arguments=()
for package in "${successor_packages[@]}"; do successor_arguments+=(-p "$package"); done
cargo publish --dry-run "${successor_arguments[@]}" \
  --no-default-features --features transport_tls --locked --jobs 2
python3 ci/verify_archives.py "$PWD" "$PWD/target/package/tmp-crate" "$PWD/target/package/audited-cohort.json" --release-kind "$release_kind"
BOMBAY_RELEASE_KIND="$release_kind" PYTHONDONTWRITEBYTECODE=1 python3 ci/verify_configuration_cohort_tests.py
PYTHONDONTWRITEBYTECODE=1 python3 ci/verify_packaged_queries_tests.py
BOMBAY_YAML_SOURCE_CORPUS="$PWD/DEFAULT_CONFIG.json5" PYTHONDONTWRITEBYTECODE=1 python3 ci/verify_packaged_queries.py --source-profile "$source_profile"
