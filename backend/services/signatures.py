"""
Deterministic detection rules shared by every stage of the pipeline.

Keeping the signatures in one place guarantees that the pre-filter
(LogAnalysisAgent.extract_metrics), the per-entry detector
(AttackDetectionAgent) and the false-positive guard (CorrelationAgent)
always agree on what counts as an attack indicator.
"""

import os
import re
from collections import Counter, defaultdict
from typing import Dict, Iterable, List, Set

IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

# Prefer the address that follows a "source" style keyword; fall back to the
# first address on the line.
SOURCE_IP_RE = re.compile(
    r"(?i)\b(?:from|src(?:_?ip)?|source(?:_?ip)?|client(?:_?ip)?|remote(?:_?addr)?|rhost|attacker)"
    r"\s*[=:]?\s*(?:ip\s*[=:]?\s*)?(\d{1,3}(?:\.\d{1,3}){3})\b"
)

ATTACK_PATTERNS: Dict[str, List[str]] = {
    "sql_injection": [
        r"(?i)(union.*select|select.*from|insert.*into|drop.*table|exec\(|execute\()",
        r"(?i)('.*or.*'|\".*or.*\"|1=1|' or '1'='1)",
    ],
    "xss": [
        r"(?i)(<script|javascript:|onerror=|onload=|<iframe)",
    ],
    "path_traversal": [
        r"(?i)(\.\.\/|\.\.\\|%2e%2e|etc/passwd|windows/system32)",
    ],
    "command_injection": [
        r"(?i)(;\s*(ls|cat|wget|curl|nc|bash|sh)\s|`.*`|\$\(.*\))",
    ],
    "brute_force": [
        r"(?i)(failed.*login|authentication.*failed|invalid.*password).*\d+.*times",
        r"(?i)multiple.*failed.*attempts",
        r"(?i)(brute[- ]?force|password spray)",
    ],
    "ddos": [
        r"(?i)(flood|ddos|dos attack|rate limit exceeded)",
        r"(?i)connection.*refused.*high.*traffic",
    ],
    "malware": [
        r"(?i)(malware|virus|trojan|ransomware|backdoor|rootkit|cryptominer|keylogger|worm\b)",
        r"(?i)(files? (were |have been )?encrypted|ransom note|vssadmin.*delete|shadow ?cop(y|ies).*delet)",
    ],
    "data_exfiltration": [
        r"(?i)(unusual.*outbound|large.*data.*transfer|exfiltrat)",
    ],
}

_COMPILED = {
    name: [re.compile(p) for p in patterns] for name, patterns in ATTACK_PATTERNS.items()
}

# Categories whose mere presence means the incident cannot be "Low".
SEVERITY_FLOORS: Dict[str, int] = {
    "malware": 60,
    "data_exfiltration": 60,
    "command_injection": 45,
}

ERROR_KEYWORDS = ["failed", "error", "denied", "blocked", "rejected", "unauthorized", "forbidden"]
SUCCESS_KEYWORDS = ["success", "accepted", "allowed"]
ATTACK_KEYWORDS = [
    "attack",
    "intrusion",
    "breach",
    "malware",
    "ransomware",
    "trojan",
    "backdoor",
    "rootkit",
    "virus",
    "exploit",
    "injection",
    "xss",
    "sql",
    "exfiltrat",
    "beacon",
]

FAILED_AUTH_RE = re.compile(
    r"(?i)(failed (login|password|authentication|logon)|authentication fail|login fail|"
    r"invalid (user|password|credentials)|logon failure|bad password)"
)


def brute_force_threshold() -> int:
    try:
        return max(2, int(os.getenv("BRUTE_FORCE_THRESHOLD", "5")))
    except ValueError:
        return 5


def detect_attack_types(line: str) -> List[str]:
    """Return every attack category whose signature matches the line."""
    detected = []
    for name, patterns in _COMPILED.items():
        if any(p.search(line or "") for p in patterns):
            detected.append(name)
    return detected


def extract_source_ip(line: str) -> str:
    match = SOURCE_IP_RE.search(line or "")
    if match:
        return match.group(1)
    match = IPV4_RE.search(line or "")
    return match.group() if match else ""


def find_brute_force(lines: Iterable[str], threshold: int | None = None) -> Dict[str, dict]:
    """
    Aggregate failed-authentication lines per source IP.

    A single "Failed login for alice from 1.2.3.4" line is not an attack, but
    `threshold` of them from the same source are. Returns
    {source_ip: {"count": attempts, "lines": set_of_lines}} for sources at or
    above the threshold.
    """
    threshold = threshold or brute_force_threshold()
    per_ip_lines: Dict[str, Set[str]] = defaultdict(set)
    per_ip_count: Counter = Counter()
    for line in lines:
        if FAILED_AUTH_RE.search(line or ""):
            ip = extract_source_ip(line)
            if ip:
                per_ip_lines[ip].add(line)
                per_ip_count[ip] += 1
    return {
        ip: {"count": count, "lines": per_ip_lines[ip]}
        for ip, count in per_ip_count.items()
        if count >= threshold
    }


def severity_floor(categories: Iterable[str]) -> int:
    return max([SEVERITY_FLOORS.get(c, 0) for c in categories] or [0])
