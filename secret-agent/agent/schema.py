# schema.py

UNIFIED_SCHEMA = {
    "id": None,                  # internal unique id
    "tool": None,                # gitleaks / trufflehog / noseyparker
    "secret_type": None,         # AWS_KEY, GITHUB_TOKEN, etc
    "secret_value_hash": None,   # hashed secret (never store raw)
    "file_path": None,           # path in repo
    "line_number": None,         # line number
    "repo": None,                # repo name
    "commit": None,              # commit hash
    "author": None,              # commit author (if available)
    "date_found": None,          # when detected
    "severity": None,            # low / medium / high
    "confidence": None,          # high / medium / low
    "found_by": []               # list of tools
}
