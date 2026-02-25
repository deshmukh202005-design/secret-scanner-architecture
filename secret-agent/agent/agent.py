import json
import subprocess
from pathlib import Path

from normalizer import normalize_gitleaks, normalize_trufflehog
from deduplicator import deduplicate



# ---------------------------------------------------------
# CONFIGURATION
# ---------------------------------------------------------

REPO_PATH = Path("../../repos/leaky-repo")   # change if needed

RAW_REPORTS = Path("../../outputs/raw_reports")
OUTPUT_FILE = Path("../outputs/final.json")

GITLEAKS_OUTPUT = RAW_REPORTS / "leaky_gitleaks.json"
TRUFFLEHOG_OUTPUT = RAW_REPORTS / "leaky_trufflehog.json"


# ---------------------------------------------------------
# Run Gitleaks
# ---------------------------------------------------------
def run_gitleaks():
    import subprocess
    import os

    print("[INFO] Running Gitleaks...")

    gitleaks_path = r"D:\Users\dsakshi\OneDrive - BMC Software, Inc\Desktop\repo\tools\gitleaks_8.30.0_windows_x64\gitleaks.exe"

    if not os.path.exists(gitleaks_path):
        print("❌ Gitleaks not found at path!")
        return

    cmd = f'"{gitleaks_path}" detect --source "{REPO_PATH}" --report-format json --report-path "{GITLEAKS_OUTPUT}"'

    print("Executing command:")
    print(cmd)

    result = subprocess.run(cmd, shell=True)

    print(f"[INFO] Gitleaks exited with code {result.returncode}")


# ---------------------------------------------------------
# Run TruffleHog
# ---------------------------------------------------------
def run_trufflehog():
    import subprocess
    import os

    print("[INFO] Running TruffleHog...")

    trufflehog_path = r"D:\Users\dsakshi\OneDrive - BMC Software, Inc\Desktop\repo\tools\trufflehog\trufflehog.exe"

    if not os.path.exists(trufflehog_path):
        print("❌ TruffleHog not found at path!")
        return

    cmd = f'"{trufflehog_path}" filesystem "{REPO_PATH}" --json > "{TRUFFLEHOG_OUTPUT}"'

    print("Executing command:")
    print(cmd)

    result = subprocess.run(cmd, shell=True)

    print(f"[INFO] TruffleHog exited with code {result.returncode}")


# ---------------------------------------------------------
# Load JSON safely
# ---------------------------------------------------------
def load_json_safe(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------
# Load TruffleHog NDJSON
# ---------------------------------------------------------
def load_trufflehog_ndjson(path):
    records = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


# ---------------------------------------------------------
# Summary
# ---------------------------------------------------------
def build_summary(records):
    return {
        "total_unique_secrets": len(records),
        "tools_used": sorted({tool for r in records for tool in r["found_by"]}),
        "high_confidence_secrets": sum(
            1 for r in records if r["confidence"] == "high"
        ),
    }


# ---------------------------------------------------------
# Main Runner
# ---------------------------------------------------------
def run():

    RAW_REPORTS.mkdir(parents=True, exist_ok=True)

    # 1️⃣ Run tools
    run_gitleaks()
    run_trufflehog()

    all_records = []

    # 2️⃣ Process Gitleaks
    if GITLEAKS_OUTPUT.exists():
        report = load_json_safe(GITLEAKS_OUTPUT)
        normalized = normalize_gitleaks(report, "leaky-repo")
        all_records.extend(normalized)

    # 3️⃣ Process TruffleHog
    if TRUFFLEHOG_OUTPUT.exists():
        report = load_trufflehog_ndjson(TRUFFLEHOG_OUTPUT)
        normalized = normalize_trufflehog(report, "leaky-repo")
        all_records.extend(normalized)

    print(f"[DEBUG] Total records before dedup: {len(all_records)}")

    # 4️⃣ Deduplicate
    final_records = deduplicate(all_records)

    print(f"[DEBUG] Total records after dedup: {len(final_records)}")


    # 6️⃣ Final Output
    output = {
        "summary": build_summary(final_records),
        "secrets": final_records
    }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)

    print("\n[+] Unified report generated successfully")
    print(f"[+] Output written to: {OUTPUT_FILE.resolve()}")


if __name__ == "__main__":
    run()
