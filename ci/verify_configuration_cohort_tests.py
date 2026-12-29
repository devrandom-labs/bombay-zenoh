"""Invert custody laws on the exact selected successors and immutable archives."""
import copy
import hashlib
import json
import os
from pathlib import Path
import tomllib
import unittest

from verify_archives import (
    CONFIGURATION_CANDIDATES, TLS_INGRESS_RELEASES, TLS_SECURITY_CANDIDATES, TLS_SECURITY_RELEASES,
    EDGES, PUBLISHED_DEPENDENCIES, ReleaseKind,
    identity, published_dependencies, published_owners, read_archive, verify_lock, verify_manifest, version,
)


class ConfigurationCohortEvidence(unittest.TestCase):
    def test_ingress_successor_preserves_exact_candidate_versions(self):
        if os.environ.get("BOMBAY_RELEASE_KIND") != "tls-ingress-successor":
            self.skipTest("requires the incoming TLS successor selection")
        ledger = json.loads(Path("target/package/audited-cohort.json").read_text())
        versions = {name: archive["version"] for name, archive in ledger.items()}
        self.assertEqual(versions, {
            "bombay-zenoh-link-tls": "1.10.4",
            "bombay-zenoh-link": "1.10.4",
            "bombay-zenoh-transport": "1.10.4",
            "bombay-zenoh": "1.10.10",
        })

    def test_actual_successor_closure_and_custody_denials(self):
        kind = ReleaseKind(os.environ.get(
            "BOMBAY_RELEASE_KIND", "programmatic-tls-and-link-authorizer-successor"))
        candidates = CONFIGURATION_CANDIDATES
        immutable = {"zenoh-link-commons", "validated_struct", "validated_struct_macros"}
        if kind in {ReleaseKind.TLS_SECURITY_SUCCESSOR, ReleaseKind.TLS_LISTENER_SUCCESSOR,
                    ReleaseKind.PROGRAMMATIC_TLS_AND_LINK_AUTHORIZER_SUCCESSOR}:
            candidates = TLS_SECURITY_CANDIDATES
            immutable = {"zenoh-config", "zenoh-plugin-trait", "validated_struct", "validated_struct_macros"}
        if kind in {ReleaseKind.TLS_INGRESS_SUCCESSOR, ReleaseKind.SESSION_STARTUP_SUCCESSOR}:
            immutable = {"zenoh-config", "zenoh-plugin-trait", "zenoh-link-commons", "validated_struct", "validated_struct_macros"}
            candidates = set(EDGES) - immutable
        if kind is ReleaseKind.TLS_TRANSMIT_SUCCESSOR:
            candidates = {"zenoh-transport", "zenoh"}
            immutable = {"zenoh-config", "zenoh-plugin-trait", "zenoh-link", "zenoh-link-tls",
                         "zenoh-link-commons", "validated_struct", "validated_struct_macros"}
        if kind in {ReleaseKind.MATCHING_SUCCESSOR, ReleaseKind.ENDPOINT_REPROBE_SUCCESSOR}:
            candidates = {"zenoh"}
            immutable = set(EDGES) - {"zenoh"}
        self.assertEqual(published_owners(kind), immutable)
        self.assertEqual(TLS_SECURITY_CANDIDATES, {"zenoh-link-commons", "zenoh-link-tls", "zenoh-link", "zenoh-transport", "zenoh"})
        self.assertEqual(CONFIGURATION_CANDIDATES, {
            "zenoh-config", "zenoh-link-tls", "zenoh-link", "zenoh-plugin-trait",
            "zenoh-transport", "zenoh",
        })
        self.assertEqual(published_owners(ReleaseKind.INITIAL_COHORT), set())
        self.assertEqual(published_owners(ReleaseKind.ZENOH_SUCCESSOR), set(PUBLISHED_DEPENDENCIES))
        self.assertEqual(version("zenoh", ReleaseKind.ZENOH_SUCCESSOR), "1.10.7")
        self.assertEqual(version("zenoh-config", ReleaseKind.INITIAL_COHORT), "1.10.1")
        archives = Path("target/package/tmp-crate")
        ledger = json.loads(Path("target/package/audited-cohort.json").read_text())
        self.assertEqual(set(ledger), {identity(owner) for owner in candidates})
        if kind is ReleaseKind.RECEIVE_BUDGET_SUCCESSOR:
            self.assertEqual({name: archive["version"] for name, archive in ledger.items()}, {
                "bombay-zenoh-config": "1.10.3", "bombay-zenoh-plugin-trait": "1.10.3",
                "bombay-zenoh-link-tls": "1.10.5", "bombay-zenoh-link": "1.10.5",
                "bombay-zenoh-transport": "1.10.5", "bombay-zenoh": "1.10.11",
            })
        if kind is ReleaseKind.TLS_LIFETIME_SUCCESSOR:
            self.assertEqual({name: archive["version"] for name, archive in ledger.items()}, {
                "bombay-zenoh-config": "1.10.4", "bombay-zenoh-plugin-trait": "1.10.4",
                "bombay-zenoh-link-tls": "1.10.6", "bombay-zenoh-link": "1.10.6",
                "bombay-zenoh-transport": "1.10.6", "bombay-zenoh": "1.10.12",
            })
        if kind is ReleaseKind.TLS_TRANSMIT_SUCCESSOR:
            self.assertEqual({name: archive["version"] for name, archive in ledger.items()}, {
                "bombay-zenoh-transport": "1.10.7", "bombay-zenoh": "1.10.13",
            })
        if kind is ReleaseKind.TLS_LISTENER_SUCCESSOR:
            self.assertEqual({name: archive["version"] for name, archive in ledger.items()}, {
                "bombay-zenoh-link-commons": "1.10.3", "bombay-zenoh-link-tls": "1.10.7",
                "bombay-zenoh-link": "1.10.7", "bombay-zenoh-transport": "1.10.8",
                "bombay-zenoh": "1.10.14",
            })
        if kind is ReleaseKind.TLS_CREDENTIAL_SUCCESSOR:
            self.assertEqual({name: archive["version"] for name, archive in ledger.items()}, {
                "bombay-zenoh-config": "1.10.5", "bombay-zenoh-plugin-trait": "1.10.5",
                "bombay-zenoh-link-tls": "1.10.8", "bombay-zenoh-link": "1.10.8",
                "bombay-zenoh-transport": "1.10.9", "bombay-zenoh": "1.10.15",
            })
        if kind is ReleaseKind.MATCHING_SUCCESSOR:
            self.assertEqual({name: archive["version"] for name, archive in ledger.items()}, {
                "bombay-zenoh": "1.10.16",
            })
        if kind is ReleaseKind.SESSION_STARTUP_SUCCESSOR:
            self.assertEqual({name: archive["version"] for name, archive in ledger.items()}, {
                "bombay-zenoh-link-tls": "1.11.0", "bombay-zenoh-link": "1.11.0",
                "bombay-zenoh-transport": "1.10.10", "bombay-zenoh": "1.11.0",
            })
        if kind is ReleaseKind.ENDPOINT_REPROBE_SUCCESSOR:
            self.assertEqual({name: archive["version"] for name, archive in ledger.items()}, {
                "bombay-zenoh": "1.12.0",
            })
        if kind is ReleaseKind.RESPONSE_FINAL_AND_TOPIC_REVOCATION_SUCCESSOR:
            self.assertEqual({name: archive["version"] for name, archive in ledger.items()}, {
                "bombay-zenoh-config": "1.10.6", "bombay-zenoh-plugin-trait": "1.10.6",
                "bombay-zenoh-link-tls": "1.11.1", "bombay-zenoh-link": "1.11.1",
                "bombay-zenoh-transport": "1.10.11", "bombay-zenoh": "1.13.0",
            })
        if kind is ReleaseKind.QUERY_SLOT_AND_ROUTER_CLOSE_SUCCESSOR:
            self.assertEqual({name: archive["version"] for name, archive in ledger.items()}, {
                "bombay-zenoh-config": "1.10.7", "bombay-zenoh-plugin-trait": "1.10.7",
                "bombay-zenoh-link-tls": "1.11.2", "bombay-zenoh-link": "1.11.2",
                "bombay-zenoh-transport": "1.10.12", "bombay-zenoh": "1.13.1",
            })
        if kind is ReleaseKind.PROGRAMMATIC_TLS_AND_LINK_AUTHORIZER_SUCCESSOR:
            self.assertEqual({name: archive["version"] for name, archive in ledger.items()}, {
                "bombay-zenoh-link-commons": "1.10.4", "bombay-zenoh-link-tls": "1.11.3",
                "bombay-zenoh-link": "1.11.3", "bombay-zenoh-transport": "1.10.13",
                "bombay-zenoh": "1.14.0",
            })
        contents, checksums = {}, {}
        for owner in EDGES:
            prefix = identity(owner) + "-" + version(owner, kind)
            archive = archives / (prefix + ".crate")
            checksum = published_dependencies(kind)[owner] if owner in immutable else ledger[identity(owner)]["checksum"]
            self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), checksum)
            contents[owner] = read_archive(archive, prefix, checksum)
            with self.subTest(owner=owner), self.assertRaisesRegex(ValueError, "required archive checksum"):
                read_archive(archive, prefix, None)
            restored = read_archive(archive, prefix, checksum)
            self.assertEqual(restored, contents[owner])
            checksums[identity(owner)] = checksum
        manifest = tomllib.loads(contents["zenoh"]["Cargo.toml"].decode())
        for owner in candidates:
            successor = tomllib.loads(contents[owner]["Cargo.toml"].decode())
            verify_manifest(owner, successor, kind)
            for floor in (None, "1.75.0"):
                changed = copy.deepcopy(successor)
                if floor is None:
                    changed["package"].pop("rust-version")
                else:
                    changed["package"]["rust-version"] = floor
                with self.subTest(owner=owner, floor=floor), self.assertRaisesRegex(ValueError, "verified compiler floor"):
                    verify_manifest(owner, changed, kind)
            verify_manifest(owner, successor, kind)
        if kind in TLS_SECURITY_RELEASES:
            for owner in ("zenoh-link-commons", "zenoh-link-tls"):
                successor = tomllib.loads(contents[owner]["Cargo.toml"].decode())
                for minimum in (None, "0.23.45"):
                    changed = copy.deepcopy(successor)
                    if minimum is None:
                        changed["dependencies"]["rustls"].pop("version")
                    else:
                        changed["dependencies"]["rustls"]["version"] = minimum
                    with self.subTest(owner=owner, minimum=minimum), self.assertRaisesRegex(ValueError, "Rustls minimum"):
                        verify_manifest(owner, changed, kind)
                verify_manifest(owner, successor, kind)
        lock = tomllib.loads(contents["zenoh"]["Cargo.lock"].decode())
        if kind in TLS_SECURITY_RELEASES:
            for owner in candidates & TLS_SECURITY_CANDIDATES:
                successor = tomllib.loads(contents[owner]["Cargo.lock"].decode())
                changed = copy.deepcopy(successor)
                next(package for package in changed["package"] if package["name"] == "rustls")["version"] = "0.23.45"
                with self.subTest(owner=owner), self.assertRaisesRegex(ValueError, "locked Rustls minimum"):
                    verify_lock(owner, changed, checksums, kind)
                verify_lock(owner, successor, checksums, kind)
        if kind in TLS_INGRESS_RELEASES:
            for owner in EDGES:
                successor = tomllib.loads(contents[owner]["Cargo.toml"].decode())
                for alias in ("tls-listener", "retired-listener"):
                    changed = copy.deepcopy(successor)
                    changed.setdefault("dependencies", {})[alias] = {"package": "tls-listener", "version": "0.11.2"}
                    with self.subTest(owner=owner, alias=alias), self.assertRaisesRegex(ValueError, "retired listener dependency"):
                        verify_manifest(owner, changed, kind)
                verify_manifest(owner, successor, kind)
                successor_lock = tomllib.loads(contents[owner]["Cargo.lock"].decode())
                changed = copy.deepcopy(successor_lock)
                changed["package"].append({"name": "tls-listener", "version": "0.11.2",
                                           "source": "registry+https://github.com/rust-lang/crates.io-index"})
                with self.subTest(owner=owner), self.assertRaisesRegex(ValueError, "retired locked listener"):
                    verify_lock(owner, changed, checksums, kind)
                verify_lock(owner, successor_lock, checksums, kind)
        verify_manifest("zenoh", manifest, kind)
        verify_lock("zenoh", lock, checksums, kind)
        wrong_version = copy.deepcopy(manifest)
        wrong_version["dependencies"]["zenoh-config"]["version"] = "=1.10.1"
        with self.assertRaisesRegex(ValueError, "edge version zenoh-config"):
            verify_manifest("zenoh", wrong_version, kind)
        extra_feature = copy.deepcopy(manifest)
        extra_feature["features"]["compression"] = []
        with self.assertRaisesRegex(ValueError, "unsupported or missing features"):
            verify_manifest("zenoh", extra_feature, kind)
        for defect in ("checksum", "duplicate", "version"):
            changed = copy.deepcopy(lock)
            config = next(package for package in changed["package"] if package["name"] == "bombay-zenoh-config")
            if defect == "checksum":
                config["checksum"] = "0" * 64
                diagnostic = "locked checksum bombay-zenoh-config"
            elif defect == "duplicate":
                changed["package"].append(copy.deepcopy(config))
                diagnostic = "duplicate controlled locked package"
            else:
                config["version"] = "1.10.1"
                diagnostic = "locked version bombay-zenoh-config"
            with self.subTest(defect=defect), self.assertRaisesRegex(ValueError, diagnostic):
                verify_lock("zenoh", changed, checksums, kind)
            verify_lock("zenoh", lock, checksums, kind)
        verify_manifest("zenoh", manifest, kind)


if __name__ == "__main__":
    unittest.main()
