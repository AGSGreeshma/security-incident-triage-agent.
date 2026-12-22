#!/usr/bin/env python3
"""Build the local MITRE ATT&CK STIX bundle.

The full MITRE enterprise-attack.json is ~40 MB and needs a download. The
demo must work offline, so this writes a STIX 2.1 bundle covering the
techniques the sample dataset actually references, plus their parents.

Names and tactics are the real ATT&CK values. The STIX object UUIDs are
*not* MITRE's - they are derived deterministically from the technique id, so
the file is reproducible. Nothing in this system keys off the STIX UUID; the
lookup is by `external_references[].external_id`, exactly as it is in MITRE's
own export. Point ATTACK_STIX_PATH at the real bundle and the loader reads it
unchanged.

Usage:
    python tools/build_attack_bundle.py --out data/attack/enterprise-attack.json
"""

from __future__ import annotations

import argparse
import json
import uuid
from pathlib import Path
from typing import Any

NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")

WINDOWS = ["Windows"]
MULTI = ["Windows", "macOS", "Linux"]
CLOUD = ["Azure AD", "Office 365", "SaaS", "IaaS", "Google Workspace"]

# (technique_id, name, [tactic slugs], is_subtechnique, platforms)
TECHNIQUES: list[tuple[str, str, list[str], bool, list[str]]] = [
    ("T1003", "OS Credential Dumping", ["credential-access"], False, MULTI),
    ("T1003.001", "LSASS Memory", ["credential-access"], True, WINDOWS),
    ("T1021", "Remote Services", ["lateral-movement"], False, MULTI),
    ("T1021.002", "SMB/Windows Admin Shares", ["lateral-movement"], True, WINDOWS),
    ("T1041", "Exfiltration Over C2 Channel", ["exfiltration"], False, MULTI),
    ("T1059", "Command and Scripting Interpreter", ["execution"], False, MULTI),
    ("T1059.001", "PowerShell", ["execution"], True, WINDOWS),
    ("T1069", "Permission Groups Discovery", ["discovery"], False, MULTI),
    ("T1069.002", "Domain Groups", ["discovery"], True, WINDOWS),
    ("T1071", "Application Layer Protocol", ["command-and-control"], False, MULTI),
    ("T1071.001", "Web Protocols", ["command-and-control"], True, MULTI),
    ("T1071.004", "DNS", ["command-and-control"], True, MULTI),
    ("T1074", "Data Staged", ["collection"], False, MULTI),
    ("T1074.001", "Local Data Staging", ["collection"], True, MULTI),
    (
        "T1078",
        "Valid Accounts",
        ["defense-evasion", "persistence", "privilege-escalation", "initial-access"],
        False,
        MULTI + CLOUD,
    ),
    (
        "T1078.004",
        "Cloud Accounts",
        ["defense-evasion", "persistence", "privilege-escalation", "initial-access"],
        True,
        CLOUD,
    ),
    ("T1082", "System Information Discovery", ["discovery"], False, MULTI),
    ("T1087", "Account Discovery", ["discovery"], False, MULTI),
    ("T1087.002", "Domain Account", ["discovery"], True, WINDOWS),
    (
        "T1098",
        "Account Manipulation",
        ["persistence", "privilege-escalation"],
        False,
        MULTI + CLOUD,
    ),
    ("T1105", "Ingress Tool Transfer", ["command-and-control"], False, MULTI),
    ("T1190", "Exploit Public-Facing Application", ["initial-access"], False, MULTI),
    ("T1505", "Server Software Component", ["persistence"], False, MULTI),
    ("T1505.003", "Web Shell", ["persistence"], True, MULTI),
    ("T1560", "Archive Collected Data", ["collection"], False, MULTI),
    ("T1560.001", "Archive via Utility", ["collection"], True, MULTI),
    ("T1566", "Phishing", ["initial-access"], False, MULTI + CLOUD),
    ("T1566.001", "Spearphishing Attachment", ["initial-access"], True, MULTI),
    ("T1569", "System Services", ["execution"], False, MULTI),
    ("T1569.002", "Service Execution", ["execution"], True, WINDOWS),
    (
        "T1621",
        "Multi-Factor Authentication Request Generation",
        ["credential-access"],
        False,
        CLOUD + WINDOWS,
    ),
]


def technique_url(technique_id: str) -> str:
    if "." in technique_id:
        parent, sub = technique_id.split(".", 1)
        return f"https://attack.mitre.org/techniques/{parent}/{sub}"
    return f"https://attack.mitre.org/techniques/{technique_id}"


def build_bundle() -> dict[str, Any]:
    objects: list[dict[str, Any]] = []
    for technique_id, name, tactics, is_sub, platforms in TECHNIQUES:
        objects.append(
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": f"attack-pattern--{uuid.uuid5(NAMESPACE, technique_id)}",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "name": name,
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": tactic} for tactic in tactics
                ],
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": technique_id,
                        "url": technique_url(technique_id),
                    }
                ],
                "x_mitre_is_subtechnique": is_sub,
                "x_mitre_platforms": platforms,
                "x_mitre_domains": ["enterprise-attack"],
                "x_mitre_version": "1.0",
            }
        )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(NAMESPACE, 'triage-enterprise-attack')}",
        "spec_version": "2.1",
        "x_triage_note": (
            "Repo-local ATT&CK subset for offline use. Names and tactics are the "
            "real ATT&CK values; STIX UUIDs are derived, not MITRE's. Lookup is by "
            "external_id, so the full MITRE export can be used instead."
        ),
        "objects": objects,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the local ATT&CK STIX bundle.")
    parser.add_argument("--out", default="data/attack/enterprise-attack.json")
    args = parser.parse_args(argv)

    bundle = build_bundle()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")

    subs = sum(1 for o in bundle["objects"] if o["x_mitre_is_subtechnique"])
    print(f"wrote {len(bundle['objects'])} techniques ({subs} sub-techniques) -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
