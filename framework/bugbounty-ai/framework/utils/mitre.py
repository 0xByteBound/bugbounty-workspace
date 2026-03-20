"""
framework/utils/mitre.py
Lightweight MITRE ATT&CK mapping used for enriching VulnGraph nodes.
Maps attack category labels (from SecureBERT) to MITRE tactic IDs.
"""
from typing import List

# Maps classifier label → list of MITRE ATT&CK tactic IDs
CATEGORY_TO_MITRE: dict = {
    "rce":          ["TA0002", "TA0008"],   # Execution, Lateral Movement
    "sqli":         ["TA0006", "TA0009"],   # Credential Access, Collection
    "xss":          ["TA0001", "TA0009"],   # Initial Access, Collection
    "ssrf":         ["TA0007", "TA0008"],   # Discovery, Lateral Movement
    "lfi":          ["TA0007", "TA0006"],   # Discovery, Credential Access
    "idor":         ["TA0006", "TA0009"],   # Credential Access, Collection
    "xxe":          ["TA0007", "TA0009"],   # Discovery, Collection
    "ssti":         ["TA0002", "TA0040"],   # Execution, Impact
    "deserialization": ["TA0002"],          # Execution
    "open_redirect": ["TA0001"],            # Initial Access
    "csrf":          ["TA0009"],            # Collection
    "upload":        ["TA0002", "TA0003"],  # Execution, Persistence
    "path_traversal":["TA0007", "TA0006"],  # Discovery, Credential Access
    "log4j":         ["TA0002", "TA0011"],  # Execution, C2
    "default_creds": ["TA0001", "TA0006"],  # Initial Access, Credential Access
    "info_disclosure":["TA0007"],           # Discovery
    "misconfig":     ["TA0007", "TA0001"],  # Discovery, Initial Access
    "unknown":       [],
}

# Human-readable tactic names
TACTIC_NAMES: dict = {
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0010": "Exfiltration",
    "TA0011": "Command and Control",
    "TA0040": "Impact",
}


def get_tactics(category: str) -> List[str]:
    """Return MITRE tactic IDs for a given attack category string."""
    return CATEGORY_TO_MITRE.get(category.lower(), [])


def get_tactic_names(category: str) -> List[str]:
    """Return human-readable tactic names for a given attack category."""
    return [TACTIC_NAMES.get(tid, tid) for tid in get_tactics(category)]


def enrich_with_mitre(result_dict: dict) -> dict:
    """
    Given a dict with 'attack_category', injects 'mitre_tactics' and
    'mitre_tactic_names' keys in-place and returns the dict.
    """
    cat = result_dict.get("attack_category", "unknown")
    result_dict["mitre_tactics"]      = get_tactics(cat)
    result_dict["mitre_tactic_names"] = get_tactic_names(cat)
    return result_dict
