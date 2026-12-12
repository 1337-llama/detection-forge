"""Stable finding codes for `forge lint`."""

CODES: dict[str, str] = {
    "DF001": "file is not valid YAML",
    "DF002": "rule fails the Sigma v2.1.0 JSON schema",
    "DF003": "pySigma cannot parse the rule",
    "DF010": "required field is missing",
    "DF011": "author is not the project handle",
    "DF012": "id is not a UUID v4",
    "DF020": "rule has no ATT&CK technique tag",
    "DF021": "ATT&CK technique tag is unknown, revoked or deprecated",
    "DF022": "tactic tag is missing",
    "DF030": "regular expression is unsafe",
    "DF040": "rule id is used by more than one file",
    "DF050": "rule at status test or stable is not at coverage level validated",
    "DF060": "agent rule has no committed run trace",
}
