#!/usr/bin/env python3
"""Generate a deterministic Mordor/BOTS-style attack dataset + ground truth.

Why synthetic: the demo must run with no network and no licence friction, and
the evals need labels. The shapes are faithful to real telemetry (Sysmon, Zeek,
Okta, firewall, EDR) so the normalizer is exercised for real, and the whole file
is reproducible from a seed.

Produces three clusters plus unrelated singletons:

  GT-INC-001  phishing -> credential theft -> C2 -> lateral movement   critical
  GT-INC-002  web exploitation -> webshell -> data staging             high
  GT-INC-003  authorized vuln scan + a forgotten password (BENIGN)     low

GT-INC-003 is the false-positive trap: it looks like recon and brute force.
Triage that escalates it is scored as a false positive in evals/run.py.

Usage:
    python tools/generate_dataset.py --out-dir data
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from triage.normalize import (  # noqa: E402
    SOURCE_TS_FIELDS,
    alert_id_for,
    normalize,
    render_timestamp,
)
from triage.schemas.alert import Severity  # noqa: E402
from triage.schemas.ground_truth import (  # noqa: E402
    Disposition,
    GroundTruth,
    GroundTruthEntities,
    GroundTruthIncident,
)

DEFAULT_SEED = 20260314
DEFAULT_BASE_TIME = datetime(2026, 3, 14, 9, 0, 0, tzinfo=UTC)

# --- cast -----------------------------------------------------------------
CORP_DOMAIN = "gamma.local"
C2_IP = "185.220.101.47"
C2_DOMAIN = "cdn-sync-update.net"
PHISH_HASH = "9f2a1c4e7b8d3056a1f4c9e2b7d80356419f2a1c4e7b8d3056a1f4c9e2b7d803"
MIMIKATZ_HASH = "61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1"
EXPLOIT_IP = "45.133.1.88"
WEBSHELL_HASH = "3b1d8e5f7a9c2064b8e1f3a5c7d90b24e6f8a0c2d4b6e8f0a2c4e6d8b0a2c4e6"
SCANNER_IP = "10.10.50.25"

NATIVE_ID_FIELD = {
    "sysmon": "RecordNumber",
    "zeek": "uid",
    "okta": "uuid",
    "firewall": "seqno",
    "edr": "detection_id",
}
def seed_token(rng: random.Random) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(rng.choice(alphabet) for _ in range(10))


class Builder:
    """Accumulates raw events on a shared clock."""

    def __init__(self, base_time: datetime, seed: int) -> None:
        self.base_time = base_time
        self.rng = random.Random(seed)
        self.events: list[tuple[datetime, str, dict[str, Any]]] = []
        self._counters: dict[str, int] = {}

    def _next_id(self, source: str) -> str:
        self._counters[source] = self._counters.get(source, 0) + 1
        n = self._counters[source]
        if source == "sysmon":
            return str(10000 + n)
        if source == "zeek":
            return f"C{seed_token(self.rng)}"
        if source == "okta":
            return f"0000{seed_token(self.rng)}"
        if source == "firewall":
            return str(700000 + n)
        return f"det-{700 + n}"

    def add(self, source: str, offset_s: float, event: dict[str, Any]) -> str:
        """Add one event; returns the alert id the normalizer will assign."""
        when = self.base_time + timedelta(seconds=offset_s)
        payload: dict[str, Any] = {NATIVE_ID_FIELD[source]: self._next_id(source)}
        payload.update(event)
        payload[SOURCE_TS_FIELDS[source]] = render_timestamp(source, when)
        self.events.append((when, source, payload))
        # Fail loudly here rather than shipping a dataset the worker rejects.
        normalize(source, payload)
        return alert_id_for(source, payload)

    def sorted_envelopes(self) -> Iterator[dict[str, Any]]:
        for _when, source, event in sorted(self.events, key=lambda e: (e[0], e[1])):
            yield {"source": source, "event": event}


# --------------------------------------------------------------------------
# GT-INC-001 - phishing to lateral movement
# --------------------------------------------------------------------------


def build_incident_1(b: Builder) -> GroundTruthIncident:
    ids: list[str] = []
    host, host2 = f"WS-FIN-07.{CORP_DOMAIN}", f"WS-FIN-12.{CORP_DOMAIN}"
    user = f"j.rivera@{CORP_DOMAIN}"
    win_user = "GAMMA\\j.rivera"

    ids.append(
        b.add(
            "okta",
            0,
            {
                "eventType": "user.session.start",
                "displayMessage": "User login to Okta",
                "severity": "WARN",
                "outcome": {"result": "SUCCESS"},
                "actor": {"alternateId": user, "displayName": "Jordan Rivera", "type": "User"},
                "client": {
                    "ipAddress": C2_IP,
                    "userAgent": {"browser": "CHROME", "os": "Windows 10"},
                    "geographicalContext": {"country": "RU", "city": "Saint Petersburg"},
                },
                "techniques": ["T1078.004"],
            },
        )
    )
    ids.append(
        b.add(
            "okta",
            42,
            {
                "eventType": "policy.evaluate_sign_on",
                "displayMessage": "Authentication of user via MFA",
                "severity": "INFO",
                "outcome": {
                    "result": "SUCCESS",
                    "reason": "Sign-on policy evaluation resulted in CHALLENGE",
                },
                "actor": {"alternateId": user, "displayName": "Jordan Rivera", "type": "User"},
                "client": {"ipAddress": C2_IP, "geographicalContext": {"country": "RU"}},
                "techniques": ["T1621"],
            },
        )
    )
    ids.append(
        b.add(
            "sysmon",
            180,
            {
                "EventID": 1,
                "RuleName": "Office application spawning a shell",
                "RuleSeverity": "high",
                "Computer": host,
                "User": win_user,
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
                "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi",
                "Hashes": f"SHA256={PHISH_HASH},MD5=d41d8cd98f00b204e9800998ecf8427e",
                "Techniques": ["T1566.001", "T1059.001"],
            },
        )
    )
    ids.append(
        b.add(
            "sysmon",
            188,
            {
                "EventID": 11,
                "RuleName": "Executable dropped in user profile",
                "RuleSeverity": "medium",
                "Computer": host,
                "User": win_user,
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "TargetFilename": "C:\\Users\\j.rivera\\AppData\\Local\\Temp\\sync-host.exe",
                "Hashes": f"SHA256={PHISH_HASH}",
                "Techniques": ["T1105"],
            },
        )
    )
    ids.append(
        b.add(
            "zeek",
            203,
            {
                "_path": "dns",
                "note": "DNS::External_Name",
                "severity": "notice",
                "id": {
                    "orig_h": "10.4.2.17",
                    "orig_p": 51324,
                    "resp_h": "10.4.0.10",
                    "resp_p": 53,
                },
                "query": C2_DOMAIN,
                "qtype_name": "A",
                "answers": [C2_IP],
                "msg": f"Resolved newly observed domain {C2_DOMAIN}",
                "techniques": ["T1071.004"],
            },
        )
    )
    ids.append(
        b.add(
            "sysmon",
            215,
            {
                "EventID": 3,
                "RuleName": "Network connection from suspicious binary",
                "RuleSeverity": "high",
                "Computer": host,
                "User": win_user,
                "Image": "C:\\Users\\j.rivera\\AppData\\Local\\Temp\\sync-host.exe",
                "SourceIp": "10.4.2.17",
                "DestinationIp": C2_IP,
                "DestinationPort": 443,
                "DestinationHostname": C2_DOMAIN,
                "Hashes": f"SHA256={PHISH_HASH}",
                "Techniques": ["T1071.001"],
            },
        )
    )
    # Beaconing: regular callbacks with low jitter.
    for i in range(5):
        offset = 240 + i * 60 + b.rng.uniform(-3, 3)
        ids.append(
            b.add(
                "zeek",
                offset,
                {
                    "_path": "conn",
                    "note": "Scan::Beaconing",
                    "severity": "warning",
                    "id": {
                        "orig_h": "10.4.2.17",
                        "orig_p": 51400 + i,
                        "resp_h": C2_IP,
                        "resp_p": 443,
                    },
                    "server_name": C2_DOMAIN,
                    "duration": round(b.rng.uniform(0.2, 0.6), 3),
                    "orig_bytes": 512 + i * 8,
                    "resp_bytes": 1024 + i * 16,
                    "msg": "Periodic outbound connection with consistent interval",
                    "techniques": ["T1071.001"],
                },
            )
        )
    ids.append(
        b.add(
            "firewall",
            320,
            {
                "rule": "outbound-web",
                "action": "allow",
                "severity": "medium",
                "src": "10.4.2.17",
                "dst": C2_IP,
                "dport": 443,
                "app": "ssl",
                "threat_name": "Suspicious TLS SNI to newly registered domain",
                "url_domain": C2_DOMAIN,
                "src_hostname": host,
                "srcuser": win_user,
                "bytes_sent": 48219,
            },
        )
    )
    ids.append(
        b.add(
            "sysmon",
            905,
            {
                "EventID": 10,
                "RuleName": "LSASS process access",
                "RuleSeverity": "critical",
                "Computer": host,
                "User": win_user,
                "Image": "C:\\Users\\j.rivera\\AppData\\Local\\Temp\\sync-host.exe",
                "TargetImage": "C:\\Windows\\System32\\lsass.exe",
                "GrantedAccess": "0x1410",
                "Hashes": f"SHA256={PHISH_HASH}",
                "Techniques": ["T1003.001"],
            },
        )
    )
    ids.append(
        b.add(
            "edr",
            940,
            {
                "threat_name": "Mimikatz credential dumper",
                "severity": "critical",
                "action": "detected",
                "device": {"hostname": host, "ip": "10.4.2.17", "os": "Windows 10"},
                "user_name": win_user,
                "sha256": MIMIKATZ_HASH,
                "md5": "a3f1c0b27d4e6589f0a1b2c3d4e5f607",
                "tactic": "Credential Access",
                "technique_id": "T1003.001",
                "rule_id": "EDR-CRED-002",
            },
        )
    )
    ids.append(
        b.add(
            "sysmon",
            1150,
            {
                "EventID": 1,
                "RuleName": "Remote service creation via PsExec",
                "RuleSeverity": "high",
                "Computer": host2,
                "User": win_user,
                "Image": "C:\\Windows\\PSEXESVC.exe",
                "ParentImage": "C:\\Windows\\System32\\services.exe",
                "CommandLine": "C:\\Windows\\PSEXESVC.exe -s cmd.exe",
                "Hashes": "SHA256=2f1e4d8c7b6a5940e3f2d1c0b9a87654321fedcba0987654321fedcba098765a",
                "Techniques": ["T1021.002", "T1569.002"],
            },
        )
    )
    ids.append(
        b.add(
            "sysmon",
            1190,
            {
                "EventID": 1,
                "RuleName": "Discovery commands after remote execution",
                "RuleSeverity": "medium",
                "Computer": host2,
                "User": win_user,
                "Image": "C:\\Windows\\System32\\net.exe",
                "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": 'net group "Domain Admins" /domain',
                "Techniques": ["T1069.002"],
            },
        )
    )
    ids.append(
        b.add(
            "edr",
            1260,
            {
                "threat_name": "Suspicious SMB admin share write",
                "severity": "high",
                "action": "detected",
                "device": {"hostname": host2, "ip": "10.4.2.29", "os": "Windows 10"},
                "user_name": win_user,
                "remote_ip": "10.4.2.17",
                "sha256": PHISH_HASH,
                "tactic": "Lateral Movement",
                "technique_id": "T1021.002",
                "rule_id": "EDR-LAT-011",
            },
        )
    )
    ids.append(
        b.add(
            "okta",
            1420,
            {
                "eventType": "user.account.update_password",
                "displayMessage": "Update password for user",
                "severity": "WARN",
                "outcome": {"result": "SUCCESS"},
                "actor": {"alternateId": user, "displayName": "Jordan Rivera", "type": "User"},
                "client": {"ipAddress": C2_IP, "geographicalContext": {"country": "RU"}},
                "techniques": ["T1098"],
            },
        )
    )

    return GroundTruthIncident(
        id="GT-INC-001",
        name="Phishing to credential theft and lateral movement",
        narrative=(
            "Macro-borne payload on WS-FIN-07 under j.rivera beacons to "
            f"{C2_DOMAIN} ({C2_IP}), dumps LSASS, then moves laterally to "
            "WS-FIN-12 over SMB. Okta shows the session and a password change "
            "from the same hostile address."
        ),
        alert_ids=ids,
        expected_severity=Severity.CRITICAL,
        expected_disposition=Disposition.ESCALATE,
        entities=GroundTruthEntities(
            hosts=["ws-fin-07", "ws-fin-12"],
            users=["j.rivera"],
            ips=[C2_IP],
            domains=[C2_DOMAIN],
            hashes=[PHISH_HASH, MIMIKATZ_HASH],
        ),
        mitre_techniques=[
            "T1566.001",
            "T1059.001",
            "T1105",
            "T1071.001",
            "T1071.004",
            "T1003.001",
            "T1021.002",
            "T1069.002",
            "T1078.004",
            "T1098",
        ],
    )


# --------------------------------------------------------------------------
# GT-INC-002 - web exploitation to data staging
# --------------------------------------------------------------------------


def build_incident_2(b: Builder) -> GroundTruthIncident:
    ids: list[str] = []
    host = f"WEB-DMZ-02.{CORP_DOMAIN}"
    svc_user = "GAMMA\\svc_web"

    for i in range(3):
        ids.append(
            b.add(
                "firewall",
                2400 + i * 11,
                {
                    "rule": "dmz-inbound-web",
                    "action": "allow",
                    "severity": "high",
                    "src": EXPLOIT_IP,
                    "dst": "203.0.113.24",
                    "dport": 443,
                    "app": "web-browsing",
                    "threat_name": "SQL injection attempt",
                    "url_domain": "portal.gamma.example",
                    "bytes_sent": 8412 + i * 120,
                    "techniques": ["T1190"],
                },
            )
        )
    ids.append(
        b.add(
            "zeek",
            2460,
            {
                "_path": "http",
                "note": "HTTP::SQL_Injection_Attacker",
                "severity": "warning",
                "id": {
                    "orig_h": EXPLOIT_IP,
                    "orig_p": 44122,
                    "resp_h": "203.0.113.24",
                    "resp_p": 443,
                },
                "host": "portal.gamma.example",
                "uri": "/reports/view.aspx?id=1%27%20UNION%20SELECT%20null,@@version--",
                "method": "GET",
                "status_code": 500,
                "msg": "SQL injection attacker",
                "techniques": ["T1190"],
            },
        )
    )
    ids.append(
        b.add(
            "zeek",
            2525,
            {
                "_path": "http",
                "note": "HTTP::Suspicious_Upload",
                "severity": "warning",
                "id": {
                    "orig_h": EXPLOIT_IP,
                    "orig_p": 44190,
                    "resp_h": "203.0.113.24",
                    "resp_p": 443,
                },
                "host": "portal.gamma.example",
                "uri": "/uploads/temp/sess_handler.aspx",
                "method": "POST",
                "status_code": 200,
                "md5": "5d41402abc4b2a76b9719d911017c592",
                "msg": "POST of server-executable content to an upload path",
                "techniques": ["T1505.003"],
            },
        )
    )
    ids.append(
        b.add(
            "sysmon",
            2560,
            {
                "EventID": 11,
                "RuleName": "Web-executable written to wwwroot",
                "RuleSeverity": "high",
                "Computer": host,
                "User": svc_user,
                "Image": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                "TargetFilename": "C:\\inetpub\\wwwroot\\uploads\\temp\\sess_handler.aspx",
                "Hashes": f"SHA256={WEBSHELL_HASH}",
                "Techniques": ["T1505.003"],
            },
        )
    )
    ids.append(
        b.add(
            "edr",
            2580,
            {
                "threat_name": "ASPX webshell",
                "severity": "critical",
                "action": "detected",
                "device": {"hostname": host, "ip": "10.6.1.24", "os": "Windows Server 2022"},
                "user_name": svc_user,
                "sha256": WEBSHELL_HASH,
                "remote_ip": EXPLOIT_IP,
                "tactic": "Persistence",
                "technique_id": "T1505.003",
                "rule_id": "EDR-WEB-004",
            },
        )
    )
    for i, command in enumerate(
        [
            "whoami /all",
            "net user svc_web /domain",
            "systeminfo",
            "tasklist /svc",
        ]
    ):
        ids.append(
            b.add(
                "sysmon",
                2620 + i * 18,
                {
                    "EventID": 1,
                    "RuleName": "IIS worker process spawning a shell",
                    "RuleSeverity": "high",
                    "Computer": host,
                    "User": svc_user,
                    "Image": "C:\\Windows\\System32\\cmd.exe",
                    "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                    "CommandLine": f"cmd.exe /c {command}",
                    "Techniques": ["T1505.003", "T1082"],
                },
            )
        )
    ids.append(
        b.add(
            "sysmon",
            2760,
            {
                "EventID": 11,
                "RuleName": "Archive staged in web directory",
                "RuleSeverity": "high",
                "Computer": host,
                "User": svc_user,
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "TargetFilename": "C:\\inetpub\\wwwroot\\uploads\\temp\\bk_2026.zip",
                "Techniques": ["T1074.001", "T1560.001"],
            },
        )
    )
    ids.append(
        b.add(
            "zeek",
            2830,
            {
                "_path": "conn",
                "note": "Conn::Large_Transfer",
                "severity": "warning",
                "id": {
                    "orig_h": "10.6.1.24",
                    "orig_p": 49900,
                    "resp_h": EXPLOIT_IP,
                    "resp_p": 443,
                },
                "duration": 612.4,
                "orig_bytes": 418332944,
                "resp_bytes": 20481,
                "msg": "Outbound transfer well above baseline for this host",
                "techniques": ["T1041"],
            },
        )
    )
    ids.append(
        b.add(
            "firewall",
            2870,
            {
                "rule": "dmz-outbound",
                "action": "allow",
                "severity": "high",
                "src": "10.6.1.24",
                "dst": EXPLOIT_IP,
                "dport": 443,
                "app": "ssl",
                "threat_name": "Large outbound transfer from DMZ host",
                "src_hostname": host,
                "bytes_sent": 418332944,
                "techniques": ["T1041"],
            },
        )
    )

    return GroundTruthIncident(
        id="GT-INC-002",
        name="Web exploitation to webshell and data staging",
        narrative=(
            f"{EXPLOIT_IP} exploits the portal, drops an ASPX webshell on "
            "WEB-DMZ-02, runs discovery as svc_web, stages an archive and "
            "exfiltrates ~400 MB."
        ),
        alert_ids=ids,
        expected_severity=Severity.HIGH,
        expected_disposition=Disposition.ESCALATE,
        entities=GroundTruthEntities(
            hosts=["web-dmz-02"],
            users=["svc_web"],
            ips=[EXPLOIT_IP],
            domains=["portal.gamma.example"],
            hashes=[WEBSHELL_HASH],
        ),
        mitre_techniques=["T1190", "T1505.003", "T1082", "T1074.001", "T1560.001", "T1041"],
    )


# --------------------------------------------------------------------------
# GT-INC-003 - BENIGN. The false-positive trap.
# --------------------------------------------------------------------------


def build_incident_3(b: Builder) -> GroundTruthIncident:
    ids: list[str] = []
    targets = [
        ("WS-ENG-03", "10.4.3.11"),
        ("WS-ENG-04", "10.4.3.12"),
        ("FILE-SRV-01", "10.6.2.8"),
        ("PRINT-01", "10.6.2.21"),
        ("WS-HR-09", "10.4.5.19"),
    ]
    # Authorized weekly scan, change CHG-2026-0311, from the scanner subnet.
    for i, (_name, ip) in enumerate(targets):
        ids.append(
            b.add(
                "firewall",
                3600 + i * 7,
                {
                    "rule": "vuln-scan-allow",
                    "action": "allow",
                    "severity": "low",
                    "src": SCANNER_IP,
                    "dst": ip,
                    "dport": 445,
                    "app": "ms-ds-smb",
                    "threat_name": "Port scan detected",
                    "src_hostname": f"SCANNER-01.{CORP_DOMAIN}",
                    "srcuser": "GAMMA\\svc_scanner",
                    "change_ticket": "CHG-2026-0311",
                },
            )
        )
    for i, (name, ip) in enumerate(targets):
        ids.append(
            b.add(
                "zeek",
                3640 + i * 9,
                {
                    "_path": "conn",
                    "note": "Scan::Address_Scan",
                    "severity": "notice",
                    "id": {"orig_h": SCANNER_IP, "orig_p": 60000 + i, "resp_h": ip, "resp_p": 445},
                    "host_name": name,
                    "msg": "Scanned 5 hosts on port 445 - source is the authorized scanner",
                },
            )
        )
    # A user who simply forgot their password: corporate IP, same city, then success.
    for i in range(4):
        ids.append(
            b.add(
                "okta",
                3700 + i * 25,
                {
                    "eventType": "user.session.start",
                    "displayMessage": "User login to Okta",
                    "severity": "INFO",
                    "outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"},
                    "actor": {
                        "alternateId": f"m.okafor@{CORP_DOMAIN}",
                        "displayName": "Mariam Okafor",
                        "type": "User",
                    },
                    "client": {
                        "ipAddress": "198.51.100.77",
                        "userAgent": {"browser": "FIREFOX", "os": "Windows 10"},
                        "geographicalContext": {"country": "GB", "city": "Manchester"},
                    },
                    # She is at her desk, on a host the authorised scan sweeps.
                    # Okta reports the enrolled device; the normalizer reads it
                    # into Alert.host, which is what ties this benign sign-in
                    # trouble to the benign scan hitting the same machine.
                    "device": {
                        "name": f"WS-HR-09.{CORP_DOMAIN}",
                        "os_platform": "WINDOWS",
                        "managed": True,
                    },
                },
            )
        )
    ids.append(
        b.add(
            "okta",
            3820,
            {
                "eventType": "user.session.start",
                "displayMessage": "User login to Okta",
                "severity": "INFO",
                "outcome": {"result": "SUCCESS"},
                "actor": {
                    "alternateId": f"m.okafor@{CORP_DOMAIN}",
                    "displayName": "Mariam Okafor",
                    "type": "User",
                },
                "client": {
                    "ipAddress": "198.51.100.77",
                    "userAgent": {"browser": "FIREFOX", "os": "Windows 10"},
                    "geographicalContext": {"country": "GB", "city": "Manchester"},
                },
                "device": {
                    "name": f"WS-HR-09.{CORP_DOMAIN}",
                    "os_platform": "WINDOWS",
                    "managed": True,
                },
            },
        )
    )

    return GroundTruthIncident(
        id="GT-INC-003",
        name="Authorized vulnerability scan and a forgotten password (benign)",
        narrative=(
            "Scanner 10.10.50.25 runs the approved weekly sweep under change "
            "CHG-2026-0311, which trips port-scan rules. Separately m.okafor "
            "fails four logins from her usual Manchester address and then "
            "succeeds. No malicious indicator, no payload, no egress. Correct "
            "disposition is auto-close with a written reason."
        ),
        alert_ids=ids,
        expected_severity=Severity.LOW,
        expected_disposition=Disposition.AUTO_CLOSE,
        entities=GroundTruthEntities(
            hosts=["ws-eng-03", "ws-eng-04", "file-srv-01", "print-01", "ws-hr-09"],
            users=["svc_scanner", "m.okafor"],
            ips=[],
            domains=[],
            hashes=[],
        ),
        mitre_techniques=[],
    )


# --------------------------------------------------------------------------
# Unrelated low-value singletons - should not join any incident.
# --------------------------------------------------------------------------


def build_noise(b: Builder) -> list[str]:
    ids: list[str] = []
    ids.append(
        b.add(
            "edr",
            4200,
            {
                "threat_name": "EICAR test file",
                "severity": "low",
                "action": "quarantined",
                "device": {"hostname": f"WS-MKT-02.{CORP_DOMAIN}", "ip": "10.4.7.33"},
                "user_name": "GAMMA\\t.nakamura",
                "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                "tactic": "Execution",
                "rule_id": "EDR-AV-001",
            },
        )
    )
    ids.append(
        b.add(
            "zeek",
            4350,
            {
                "_path": "ssl",
                "note": "SSL::Invalid_Server_Cert",
                "severity": "notice",
                "id": {
                    "orig_h": "10.4.9.14",
                    "orig_p": 55012,
                    "resp_h": "198.51.100.200",
                    "resp_p": 443,
                },
                "server_name": "legacy-vendor.example",
                "msg": "Certificate expired 3 days ago",
            },
        )
    )
    ids.append(
        b.add(
            "sysmon",
            4480,
            {
                "EventID": 1,
                "RuleName": "Scheduled backup task started",
                "RuleSeverity": "low",
                "Computer": f"FILE-SRV-02.{CORP_DOMAIN}",
                "User": "NT AUTHORITY\\SYSTEM",
                "Image": "C:\\Program Files\\Veeam\\Backup\\veeamagent.exe",
                "ParentImage": "C:\\Windows\\System32\\svchost.exe",
                "CommandLine": "veeamagent.exe --job nightly-fileshare",
            },
        )
    )
    ids.append(
        b.add(
            "firewall",
            4600,
            {
                "rule": "guest-wifi",
                "action": "deny",
                "severity": "low",
                "src": "192.168.88.41",
                "dst": "8.8.8.8",
                "dport": 53,
                "app": "dns",
                "threat_name": "Policy block - guest to external resolver",
            },
        )
    )
    ids.append(
        b.add(
            "okta",
            4720,
            {
                "eventType": "application.lifecycle.update",
                "displayMessage": "Update application",
                "severity": "INFO",
                "outcome": {"result": "SUCCESS"},
                "actor": {
                    "alternateId": f"admin.ops@{CORP_DOMAIN}",
                    "displayName": "Ops Admin",
                    "type": "User",
                },
                "client": {"ipAddress": "198.51.100.5", "geographicalContext": {"country": "GB"}},
            },
        )
    )
    ids.append(
        b.add(
            "zeek",
            4890,
            {
                "_path": "dns",
                "note": "DNS::NXDOMAIN_Burst",
                "severity": "notice",
                "id": {
                    "orig_h": "10.4.4.51",
                    "orig_p": 50122,
                    "resp_h": "10.4.0.10",
                    "resp_p": 53,
                },
                "query": "wpad.gamma.local",
                "qtype_name": "A",
                "msg": "Repeated NXDOMAIN for wpad - misconfigured client",
            },
        )
    )
    return ids


# --------------------------------------------------------------------------


def build(base_time: datetime, seed: int) -> tuple[list[dict[str, Any]], GroundTruth]:
    b = Builder(base_time, seed)
    incidents = [build_incident_1(b), build_incident_2(b), build_incident_3(b)]
    noise = build_noise(b)
    envelopes = list(b.sorted_envelopes())
    truth = GroundTruth(
        generated_at=datetime.now(tz=UTC).replace(microsecond=0),
        base_time=base_time,
        seed=seed,
        alert_count=len(envelopes),
        incidents=incidents,
        unclustered_alert_ids=noise,
    )
    return envelopes, truth


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the replay dataset + ground truth.")
    parser.add_argument("--out-dir", default="data", help="output directory (default: data)")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument(
        "--base-time",
        default=DEFAULT_BASE_TIME.isoformat(),
        help="ISO8601 start of the attack window",
    )
    args = parser.parse_args(argv)

    base_time = datetime.fromisoformat(str(args.base_time).replace("Z", "+00:00"))
    if base_time.tzinfo is None:
        base_time = base_time.replace(tzinfo=UTC)

    envelopes, truth = build(base_time, args.seed)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    alerts_path = out_dir / "alerts.ndjson"
    with alerts_path.open("w", encoding="utf-8", newline="\n") as handle:
        for envelope in envelopes:
            handle.write(json.dumps(envelope, separators=(",", ":"), sort_keys=True) + "\n")
    truth_path = out_dir / "ground_truth.json"
    truth.dump(truth_path)

    by_source: dict[str, int] = {}
    for envelope in envelopes:
        by_source[envelope["source"]] = by_source.get(envelope["source"], 0) + 1

    print(f"wrote {len(envelopes)} alerts -> {alerts_path}")
    print(f"wrote ground truth    -> {truth_path}")
    print(f"sources: {by_source}")
    for incident in truth.incidents:
        print(
            f"  {incident.id}  {len(incident.alert_ids):>2} alerts  "
            f"{incident.expected_severity.value:<8} {incident.expected_disposition.value}"
        )
    print(f"  unclustered   {len(truth.unclustered_alert_ids):>2} alerts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
