#!/usr/bin/env python3
"""Record intel fixtures for every indicator in the sample dataset.

Two modes.

``--live`` calls the real APIs with the keys in .env and writes exactly what
comes back. That is the mode to use once keys exist.

The default, used here, *synthesizes* responses in each API's real wire shape.
There are no keys in this environment, and the demo has to be deterministic
and offline either way. The verdicts are chosen to agree with the dataset's
ground truth: the C2 address and the payload hashes come back malicious, the
authorized scanner and the public resolver come back clean. A few are
deliberately awkward - PsExec is flagged by some engines but is a legitimate
admin tool, and the EICAR test file scores as malicious while the alert around
it is benign noise - because triage that cannot handle those is not finished.

Usage:
    python tools/record_fixtures.py                  # synthesize
    python tools/record_fixtures.py --live           # re-record from real APIs
    python tools/record_fixtures.py --check          # verify coverage only
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT))

from triage.intel.models import EnrichmentTarget, TargetType  # noqa: E402
from triage.intel.sources import (  # noqa: E402
    AbuseIPDBSource,
    MISPSource,
    VirusTotalSource,
)
from triage.intel.transport import HttpFetcher, fixture_filename  # noqa: E402
from triage.normalize import normalize_line  # noqa: E402

NETWORK_SOURCES = ("virustotal", "abuseipdb", "misp")


class Profile:
    """What a given indicator should look like to each source."""

    def __init__(
        self,
        *,
        vt_malicious: int = 0,
        vt_suspicious: int = 0,
        vt_harmless: int = 60,
        vt_undetected: int = 12,
        vt_tags: list[str] | None = None,
        vt_label: str | None = None,
        vt_found: bool = True,
        abuse_confidence: int = 0,
        abuse_reports: int = 0,
        abuse_usage: str = "Data Center/Web Hosting/Transit",
        abuse_whitelisted: bool = False,
        abuse_country: str = "US",
        misp_level: int | None = None,
        misp_tags: list[str] | None = None,
        misp_category: str = "Network activity",
        note: str = "",
    ) -> None:
        self.vt_malicious = vt_malicious
        self.vt_suspicious = vt_suspicious
        self.vt_harmless = vt_harmless
        self.vt_undetected = vt_undetected
        self.vt_tags = vt_tags or []
        self.vt_label = vt_label
        self.vt_found = vt_found
        self.abuse_confidence = abuse_confidence
        self.abuse_reports = abuse_reports
        self.abuse_usage = abuse_usage
        self.abuse_whitelisted = abuse_whitelisted
        self.abuse_country = abuse_country
        self.misp_level = misp_level
        self.misp_tags = misp_tags or []
        self.misp_category = misp_category
        self.note = note


C2_IP = "185.220.101.47"
EXPLOIT_IP = "45.133.1.88"
C2_DOMAIN = "cdn-sync-update.net"
PHISH_HASH = "9f2a1c4e7b8d3056a1f4c9e2b7d80356419f2a1c4e7b8d3056a1f4c9e2b7d803"
MIMIKATZ_HASH = "61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1"
WEBSHELL_HASH = "3b1d8e5f7a9c2064b8e1f3a5c7d90b24e6f8a0c2d4b6e8f0a2c4e6d8b0a2c4e6"
PSEXEC_HASH = "2f1e4d8c7b6a5940e3f2d1c0b9a87654321fedcba0987654321fedcba098765a"
EICAR_HASH = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

PROFILES: dict[str, Profile] = {
    C2_IP: Profile(
        vt_malicious=24,
        vt_suspicious=3,
        vt_harmless=38,
        vt_tags=["malware", "c2"],
        abuse_confidence=100,
        abuse_reports=842,
        abuse_country="RU",
        abuse_usage="Data Center/Web Hosting/Transit",
        misp_level=1,
        misp_tags=[
            'misp-galaxy:mitre-attack-pattern="Application Layer Protocol - T1071"',
            "tlp:amber",
            "type:OSINT",
        ],
        note="C2 for GT-INC-001",
    ),
    EXPLOIT_IP: Profile(
        vt_malicious=14,
        vt_suspicious=5,
        vt_harmless=44,
        vt_tags=["scanner", "exploit"],
        abuse_confidence=92,
        abuse_reports=311,
        abuse_country="NL",
        misp_level=2,
        misp_tags=[
            'misp-galaxy:mitre-attack-pattern="Exploit Public-Facing Application - T1190"',
            "tlp:green",
        ],
        note="exploitation source for GT-INC-002",
    ),
    "8.8.8.8": Profile(
        vt_malicious=0,
        vt_harmless=72,
        vt_tags=["dns"],
        abuse_confidence=0,
        abuse_reports=9,
        abuse_whitelisted=True,
        abuse_usage="Content Delivery Network",
        note="public resolver, must come back clean",
    ),
    C2_DOMAIN: Profile(
        vt_malicious=19,
        vt_suspicious=4,
        vt_harmless=41,
        vt_tags=["malware", "newly-registered"],
        misp_level=1,
        misp_tags=['misp-galaxy:mitre-attack-pattern="Ingress Tool Transfer - T1105"', "tlp:amber"],
        misp_category="Network activity",
        note="C2 domain for GT-INC-001",
    ),
    "portal.gamma.example": Profile(vt_found=False, note="our own portal; nobody has scanned it"),
    "legacy-vendor.example": Profile(vt_malicious=0, vt_harmless=66, note="expired cert, benign"),
    "wpad.gamma.local": Profile(vt_found=False, note="internal name, not resolvable publicly"),
    PHISH_HASH: Profile(
        vt_malicious=58,
        vt_suspicious=2,
        vt_harmless=4,
        vt_undetected=8,
        vt_tags=["trojan", "downloader"],
        vt_label="trojan.emotet/downloader",
        misp_level=1,
        misp_tags=['misp-galaxy:mitre-attack-pattern="Spearphishing Attachment - T1566.001"'],
        misp_category="Payload delivery",
        note="phishing payload",
    ),
    MIMIKATZ_HASH: Profile(
        vt_malicious=61,
        vt_harmless=3,
        vt_undetected=6,
        vt_tags=["hacktool", "credential-stealer"],
        vt_label="hacktool.mimikatz/credential",
        misp_level=1,
        misp_tags=['misp-galaxy:mitre-attack-pattern="LSASS Memory - T1003.001"'],
        misp_category="Payload delivery",
        note="credential dumper",
    ),
    WEBSHELL_HASH: Profile(
        vt_malicious=44,
        vt_suspicious=3,
        vt_harmless=12,
        vt_tags=["webshell", "asp"],
        vt_label="backdoor.aspxshell/webshell",
        misp_level=1,
        misp_tags=['misp-galaxy:mitre-attack-pattern="Web Shell - T1505.003"'],
        misp_category="Payload installation",
        note="ASPX webshell",
    ),
    PSEXEC_HASH: Profile(
        vt_malicious=3,
        vt_suspicious=9,
        vt_harmless=51,
        vt_tags=["sysinternals", "riskware"],
        vt_label="riskware.psexec/remoteadmin",
        note="legitimate admin tool, flagged by some engines - deliberately ambiguous",
    ),
    EICAR_HASH: Profile(
        vt_malicious=63,
        vt_harmless=2,
        vt_undetected=5,
        vt_tags=["eicar", "test-file"],
        vt_label="eicar.test/testfile",
        note="EICAR test file: scores malicious, but the alert is benign noise",
    ),
    "d41d8cd98f00b204e9800998ecf8427e": Profile(
        vt_malicious=0, vt_harmless=58, vt_tags=["empty-file"], note="md5 of the empty string"
    ),
    "a3f1c0b27d4e6589f0a1b2c3d4e5f607": Profile(
        vt_malicious=57,
        vt_harmless=4,
        vt_tags=["hacktool"],
        vt_label="hacktool.mimikatz/credential",
        note="mimikatz md5",
    ),
    "5d41402abc4b2a76b9719d911017c592": Profile(
        vt_malicious=0, vt_harmless=61, note="md5 of 'hello'"
    ),
}

DEFAULT_PROFILE = Profile()


# --------------------------------------------------------------------------
# synthesized payloads, in each API's real wire shape
# --------------------------------------------------------------------------


def virustotal_payload(target: EnrichmentTarget, profile: Profile) -> dict[str, Any]:
    object_type = {
        TargetType.IP: "ip_address",
        TargetType.DOMAIN: "domain",
    }.get(target.type, "file")

    attributes: dict[str, Any] = {
        "last_analysis_stats": {
            "harmless": profile.vt_harmless,
            "malicious": profile.vt_malicious,
            "suspicious": profile.vt_suspicious,
            "undetected": profile.vt_undetected,
            "timeout": 0,
        },
        "tags": profile.vt_tags,
        "reputation": -40 if profile.vt_malicious > 10 else 0,
        "last_analysis_date": 1773480000,
        "first_submission_date": 1773300000,
    }
    if profile.vt_label:
        attributes["popular_threat_classification"] = {
            "suggested_threat_label": profile.vt_label,
            "popular_threat_name": [{"value": profile.vt_label.split(".")[0], "count": 30}],
        }
    if target.type is TargetType.IP:
        attributes["country"] = profile.abuse_country
        attributes["as_owner"] = "EXAMPLE-AS"
    return {"data": {"id": target.value, "type": object_type, "attributes": attributes}}


def abuseipdb_payload(target: EnrichmentTarget, profile: Profile) -> dict[str, Any]:
    return {
        "data": {
            "ipAddress": target.value,
            "isPublic": True,
            "ipVersion": 4,
            "isWhitelisted": profile.abuse_whitelisted,
            "abuseConfidenceScore": profile.abuse_confidence,
            "countryCode": profile.abuse_country,
            "usageType": profile.abuse_usage,
            "isp": "Example Hosting",
            "domain": "example.net",
            "totalReports": profile.abuse_reports,
            "numDistinctUsers": max(0, profile.abuse_reports // 7),
            "lastReportedAt": "2026-03-13T22:11:04+00:00",
            "isTor": False,
        }
    }


def misp_payload(target: EnrichmentTarget, profile: Profile) -> dict[str, Any]:
    if profile.misp_level is None:
        return {"response": {"Attribute": []}}

    misp_type = {
        TargetType.IP: "ip-dst",
        TargetType.DOMAIN: "domain",
        TargetType.MD5: "md5",
        TargetType.SHA1: "sha1",
        TargetType.SHA256: "sha256",
    }[target.type]

    return {
        "response": {
            "Attribute": [
                {
                    "id": "90125",
                    "event_id": "4412",
                    "object_id": "0",
                    "category": profile.misp_category,
                    "type": misp_type,
                    "value": target.value,
                    "to_ids": True,
                    "timestamp": "1773300000",
                    "Event": {
                        "id": "4412",
                        "orgc_id": "2",
                        "info": "Operation Example - intrusion set activity (analyst headline)",
                        "threat_level_id": str(profile.misp_level),
                        "analysis": "2",
                        "date": "2026-03-10",
                        "Tag": [
                            {"id": str(i), "name": tag}
                            for i, tag in enumerate(profile.misp_tags, 1)
                        ],
                    },
                }
            ]
        }
    }


BUILDERS = {
    "virustotal": virustotal_payload,
    "abuseipdb": abuseipdb_payload,
    "misp": misp_payload,
}

SUPPORTS = {
    "virustotal": VirusTotalSource().supports,
    "abuseipdb": AbuseIPDBSource().supports,
    "misp": MISPSource().supports,
}


# --------------------------------------------------------------------------


def dataset_targets(dataset: Path) -> list[EnrichmentTarget]:
    """Every enrichable indicator in the dataset, de-duplicated, in order."""
    seen: dict[tuple[str, str], EnrichmentTarget] = {}
    with dataset.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            alert = normalize_line(line)
            for indicator in alert.indicators():
                target = EnrichmentTarget.parse(indicator.type.value, indicator.value)
                seen.setdefault((target.type.value, target.value), target)
    return list(seen.values())


def write_fixture(
    root: Path, source: str, target: EnrichmentTarget, payload: Any, status: int = 200
) -> Path:
    path = root / source / fixture_filename(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    body = payload if status == 200 else None
    path.write_text(
        json.dumps({"status": status, "payload": body}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return path


def synthesize(root: Path, targets: list[EnrichmentTarget]) -> int:
    written = 0
    for target in targets:
        profile = PROFILES.get(target.value, DEFAULT_PROFILE)
        for source in NETWORK_SOURCES:
            if target.type not in SUPPORTS[source]:
                continue
            if source == "virustotal" and not profile.vt_found:
                write_fixture(root, source, target, None, status=404)
            else:
                write_fixture(root, source, target, BUILDERS[source](target, profile))
            written += 1
    return written


async def record_live(root: Path, targets: list[EnrichmentTarget], settings: Any) -> int:
    """Call the real APIs and record verbatim."""
    sources = {
        "virustotal": VirusTotalSource(settings.virustotal_api_key),
        "abuseipdb": AbuseIPDBSource(settings.abuseipdb_api_key),
        "misp": MISPSource(settings.misp_url, settings.misp_api_key),
    }
    fetcher = HttpFetcher()
    written = 0
    try:
        for target in targets:
            for name, source in sources.items():
                if not source.handles(target) or not source.configured():
                    continue
                try:
                    outcome = await fetcher.fetch(name, target, source.build_request(target))
                except Exception as exc:  # noqa: BLE001 - keep going, report at the end
                    print(f"  ! {name}/{target}: {type(exc).__name__}: {exc}")
                    continue
                write_fixture(
                    root,
                    name,
                    target,
                    outcome.payload,
                    status=200 if outcome.found else 404,
                )
                written += 1
                print(f"  recorded {name}/{target}")
    finally:
        await fetcher.close()
    return written


def check_coverage(root: Path, targets: list[EnrichmentTarget]) -> list[str]:
    missing: list[str] = []
    for target in targets:
        for source in NETWORK_SOURCES:
            if target.type not in SUPPORTS[source]:
                continue
            if not (root / source / fixture_filename(target)).exists():
                missing.append(f"{source}/{fixture_filename(target)}")
    return missing


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Record intel fixtures for the dataset.")
    parser.add_argument("--dataset", default="data/alerts.ndjson")
    parser.add_argument("--out-dir", default="fixtures/intel")
    parser.add_argument("--live", action="store_true", help="call the real APIs")
    parser.add_argument("--check", action="store_true", help="verify coverage, write nothing")
    args = parser.parse_args(argv)

    dataset = Path(args.dataset)
    if not dataset.exists():
        print(f"dataset not found: {dataset}", file=sys.stderr)
        return 2

    root = Path(args.out_dir)
    targets = dataset_targets(dataset)
    print(f"{len(targets)} distinct indicators in {dataset}")

    if args.check:
        missing = check_coverage(root, targets)
        if missing:
            print(f"MISSING {len(missing)} fixtures:")
            for name in missing:
                print(f"  {name}")
            return 1
        print("fixture coverage: complete")
        return 0

    if args.live:
        from triage.config import get_settings

        written = asyncio.run(record_live(root, targets, get_settings()))
    else:
        written = synthesize(root, targets)

    missing = check_coverage(root, targets)
    print(f"wrote {written} fixtures -> {root}")
    if missing:
        print(f"still missing {len(missing)}: {missing[:5]}")
        return 1
    print("fixture coverage: complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
