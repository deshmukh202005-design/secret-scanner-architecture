# normalizer.py
import hashlib
from datetime import datetime

def hash_secret(secret: str) -> str:
    if not secret:
        return None
    return hashlib.sha256(secret.encode()).hexdigest()

def normalize_gitleaks(report_json, repo_name):
    """
    Normalize Gitleaks output (supports multiple formats)
    """
    normalized_records = []

    # Handle both dict and list outputs
    if isinstance(report_json, dict):
        leaks = report_json.get("Leaks", [])
    else:
        leaks = report_json

    for leak in leaks:
        record = {
            "id": None,
            "tool": "gitleaks",
            "secret_type": leak.get("RuleID"),
            "secret_value_hash": hash_secret(leak.get("Secret")),
            "file_path": leak.get("File"),
            "line_number": leak.get("StartLine"),
            "repo": repo_name,
            "commit": leak.get("Commit"),
            "author": leak.get("Author"),
            "date_found": leak.get("Date") or datetime.utcnow().isoformat(),
            "severity": leak.get("Severity", "high"),
            "confidence": "high",
            "found_by": ["gitleaks"]
        }

        normalized_records.append(record)

    return normalized_records

def normalize_trufflehog(report_list, repo_name):
    normalized_records = []

    for item in report_list:

        fs = (
            item.get("SourceMetadata", {})
                .get("Data", {})
                .get("Filesystem", {})
        )

        secret_value = item.get("Raw")

        # Safety: ensure secret_value is string
        if not isinstance(secret_value, str):
            secret_value = str(secret_value) if secret_value else ""

        record = {
            "id": None,
            "tool": "trufflehog",
            "secret_type": item.get("DetectorName"),
            "secret_value_hash": hash_secret(secret_value),
            "file_path": fs.get("file"),
            "line_number": fs.get("line"),
            "repo": repo_name,
            "commit": None,      # filesystem scan → no commit
            "author": None,
            "date_found": None,
            "severity": "high",
            "confidence": "high" if item.get("Verified") else "medium",
            "found_by": ["trufflehog"]
        }

        normalized_records.append(record)

    return normalized_records

