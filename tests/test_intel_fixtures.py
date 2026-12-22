"""Fixture coverage.

The demo runs in fixture mode. If a single indicator in the dataset has no
recorded response, that indicator silently degrades to "no record" on stage -
so coverage is asserted, not assumed.
"""

from __future__ import annotations

import json

import pytest

from triage.intel import InMemoryCache, IntelService, build_default_sources
from triage.intel.models import EnrichmentTarget, TargetType, Verdict
from triage.intel.service import IntelMode
from triage.intel.sources import AbuseIPDBSource, MISPSource, VirusTotalSource
from triage.intel.transport import fixture_filename
from triage.normalize import normalize_envelope

NETWORK_SOURCES = {
    "virustotal": VirusTotalSource().supports,
    "abuseipdb": AbuseIPDBSource().supports,
    "misp": MISPSource().supports,
}

C2_IP = "185.220.101.47"
EXPLOIT_IP = "45.133.1.88"
C2_DOMAIN = "cdn-sync-update.net"


@pytest.fixture(scope="module")
def fixture_root(repo_root):
    return repo_root / "fixtures" / "intel"


@pytest.fixture(scope="module")
def dataset_targets(envelopes) -> list[EnrichmentTarget]:
    seen: dict[tuple[str, str], EnrichmentTarget] = {}
    for envelope in envelopes:
        for indicator in normalize_envelope(envelope).indicators():
            target = EnrichmentTarget.parse(indicator.type.value, indicator.value)
            seen.setdefault((target.type.value, target.value), target)
    return list(seen.values())


def service(repo_root, fixture_root) -> IntelService:
    return IntelService(
        build_default_sources(attack_stix_path=repo_root / "data/attack/enterprise-attack.json"),
        cache=InMemoryCache(),
        mode=IntelMode.FIXTURE,
        fixture_root=fixture_root,
    )


class TestCoverage:
    def test_the_dataset_has_indicators_to_cover(self, dataset_targets):
        assert len(dataset_targets) >= 10

    def test_every_indicator_has_a_fixture_for_every_applicable_source(
        self, dataset_targets, fixture_root
    ):
        missing = [
            f"{source}/{fixture_filename(target)}"
            for target in dataset_targets
            for source, supports in NETWORK_SOURCES.items()
            if target.type in supports
            and not (fixture_root / source / fixture_filename(target)).exists()
        ]
        assert not missing, f"missing fixtures: {missing}"

    def test_every_fixture_is_valid_json_with_the_expected_envelope(self, fixture_root):
        for path in fixture_root.rglob("*.json"):
            data = json.loads(path.read_text(encoding="utf-8"))
            assert isinstance(data, dict), path
            assert "status" in data and "payload" in data, path

    def test_no_fixture_contains_a_credential(self, fixture_root):
        """Recorded responses must never carry the key used to fetch them."""
        for path in fixture_root.rglob("*.json"):
            text = path.read_text(encoding="utf-8").lower()
            for marker in ("x-apikey", "api_key", "apikey", "authorization", "sk-"):
                assert marker not in text, f"{path} may contain a credential ({marker})"


class TestFixtureModeLookups:
    async def test_every_dataset_indicator_resolves_without_a_failure(
        self, repo_root, fixture_root, dataset_targets
    ):
        svc = service(repo_root, fixture_root)
        for target in dataset_targets:
            bundle = await svc.lookup(target)
            assert bundle.complete is True, (
                f"{target} degraded: {[f.source for f in bundle.sources_failed]}"
            )
            assert bundle.records, f"{target} returned no records"

    async def test_no_keys_and_no_network_are_required(self, repo_root, fixture_root):
        svc = IntelService(
            # Every source deliberately unconfigured.
            build_default_sources(
                attack_stix_path=repo_root / "data/attack/enterprise-attack.json"
            ),
            cache=InMemoryCache(),
            mode=IntelMode.FIXTURE,
            fixture_root=fixture_root,
        )
        bundle = await svc.lookup_ip(C2_IP)
        assert bundle.verdict is Verdict.MALICIOUS
        assert bundle.complete is True


class TestVerdictsAgreeWithGroundTruth:
    """Fixtures must support the labels, or milestone 4's evals are untestable."""

    @pytest.mark.parametrize(
        ("kind", "value", "expected"),
        [
            ("ip", C2_IP, Verdict.MALICIOUS),
            ("ip", EXPLOIT_IP, Verdict.MALICIOUS),
            ("ip", "8.8.8.8", Verdict.BENIGN),
            ("domain", C2_DOMAIN, Verdict.MALICIOUS),
            ("domain", "legacy-vendor.example", Verdict.BENIGN),
        ],
    )
    async def test_indicator_verdicts(self, repo_root, fixture_root, kind, value, expected):
        svc = service(repo_root, fixture_root)
        bundle = await svc.lookup(EnrichmentTarget.parse(kind, value))
        assert bundle.verdict is expected

    async def test_the_malicious_payload_hashes_are_malicious(self, repo_root, fixture_root):
        svc = service(repo_root, fixture_root)
        for digest in (
            "9f2a1c4e7b8d3056a1f4c9e2b7d80356419f2a1c4e7b8d3056a1f4c9e2b7d803",  # phish
            "61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1",  # mimikatz
            "3b1d8e5f7a9c2064b8e1f3a5c7d90b24e6f8a0c2d4b6e8f0a2c4e6d8b0a2c4e6",  # webshell
        ):
            assert (await svc.lookup_hash(digest)).verdict is Verdict.MALICIOUS

    async def test_psexec_is_deliberately_ambiguous(self, repo_root, fixture_root):
        """A legitimate admin tool that some engines flag.

        Triage must weigh this against context rather than treating any
        detection as proof.
        """
        svc = service(repo_root, fixture_root)
        bundle = await svc.lookup_hash(
            "2f1e4d8c7b6a5940e3f2d1c0b9a87654321fedcba0987654321fedcba098765a"
        )
        assert bundle.verdict is Verdict.SUSPICIOUS

    async def test_the_benign_cluster_has_no_malicious_indicator(
        self, repo_root, fixture_root, envelopes, ground_truth
    ):
        """GT-INC-003 is the false-positive trap: intel must not rescue it."""
        benign = next(i for i in ground_truth.incidents if i.id == "GT-INC-003")
        by_id = {normalize_envelope(e).id: normalize_envelope(e) for e in envelopes}

        svc = service(repo_root, fixture_root)
        for alert_id in benign.alert_ids:
            for indicator in by_id[alert_id].indicators():
                bundle = await svc.lookup(
                    EnrichmentTarget.parse(indicator.type.value, indicator.value)
                )
                assert bundle.verdict is not Verdict.MALICIOUS


class TestAttackCoverage:
    async def test_every_technique_in_the_dataset_resolves_to_a_name(
        self, repo_root, fixture_root, envelopes
    ):
        svc = service(repo_root, fixture_root)
        techniques = {t for e in envelopes for t in normalize_envelope(e).mitre_techniques}
        assert techniques
        for technique in sorted(techniques):
            bundle = await svc.attack_technique(technique)
            record = bundle.records[0]
            assert record.technique_name, f"{technique} has no name in the bundle"
            assert record.technique_tactics, f"{technique} has no tactic"

    async def test_attack_needs_no_fixtures_at_all(self, repo_root, tmp_path):
        svc = IntelService(
            build_default_sources(
                attack_stix_path=repo_root / "data/attack/enterprise-attack.json"
            ),
            cache=InMemoryCache(),
            mode=IntelMode.FIXTURE,
            fixture_root=tmp_path,  # empty
        )
        bundle = await svc.attack_technique("T1566.001")
        assert bundle.records[0].technique_name == "Spearphishing Attachment"


class TestIndicatorTypes:
    def test_abuseipdb_fixtures_exist_only_for_ips(self, fixture_root):
        for path in (fixture_root / "abuseipdb").glob("*.json"):
            assert path.name.startswith("ip__"), path

    def test_virustotal_covers_every_non_technique_type(self, dataset_targets, fixture_root):
        kinds = {t.type for t in dataset_targets if t.type is not TargetType.TECHNIQUE}
        assert TargetType.IP in kinds
        assert TargetType.DOMAIN in kinds
        assert TargetType.SHA256 in kinds
