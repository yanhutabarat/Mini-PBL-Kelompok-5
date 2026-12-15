import json
from datetime import datetime
from pathlib import Path


AUDIT_LOG_PATH = Path.home() / ".safe_download_advisor_audit.jsonl"


def log_analysis(analysis_type, result):
    if analysis_type == "url":
        entry_type = "URL"
        input_value = result["url"]
        reputation = result["reputation_checks"]
    elif analysis_type == "file":
        entry_type = "File"
        input_value = result["file_path"]
        reputation = [result["reputation"]]
    else:
        raise ValueError("Unsupported analysis type: {}".format(analysis_type))

    entry = {
        "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
        "type": entry_type,
        "input": input_value,
        "score": result["score"],
        "status": result["status"],
        "findings": result["findings"],
        "reputation": reputation,
        "recommendation": result["recommendation"],
    }
    if analysis_type == "file":
        entry["sha256"] = result["sha256"]
        entry["size_bytes"] = result["size_bytes"]
        entry["extension"] = result["extension"]

    with AUDIT_LOG_PATH.open("a", encoding="utf-8") as audit_file:
        audit_file.write(json.dumps(entry, ensure_ascii=False) + "\n")


def read_audit_log():
    try:
        audit_file = AUDIT_LOG_PATH.open(encoding="utf-8")
    except FileNotFoundError:
        return []

    entries = []
    with audit_file:
        for line_number, line in enumerate(audit_file, start=1):
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as error:
                raise RuntimeError(
                    "Audit log is invalid at line {}: {}".format(line_number, error)
                ) from error
            if not isinstance(entry, dict):
                raise RuntimeError(
                    "Audit log entry at line {} is not an object.".format(line_number)
                )
            required_fields = {
                "timestamp",
                "type",
                "input",
                "score",
                "status",
                "findings",
                "reputation",
                "recommendation",
            }
            if not required_fields.issubset(entry):
                raise RuntimeError(
                    "Audit log entry at line {} is missing required fields.".format(
                        line_number
                    )
                )
            entries.append(entry)
    return entries
