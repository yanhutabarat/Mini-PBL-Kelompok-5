import hashlib
import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from api_config import get_api_key


RISKY_EXTENSIONS = {".exe", ".scr", ".bat", ".sh"}


def _check_virustotal_hash(sha256, api_key):
    request = Request(
        "https://www.virustotal.com/api/v3/files/" + sha256,
        headers={"x-apikey": api_key},
    )
    try:
        with urlopen(request, timeout=5) as response:
            data = json.loads(response.read().decode("utf-8"))
        if not isinstance(data, dict):
            return None, "VirusTotal: scan statistics unavailable."
        file_data = data.get("data")
        if not isinstance(file_data, dict):
            return None, "VirusTotal: scan statistics unavailable."
        attributes = file_data.get("attributes")
        if not isinstance(attributes, dict):
            return None, "VirusTotal: scan statistics unavailable."
        stats = attributes.get("last_analysis_stats")
        if not isinstance(stats, dict):
            return None, "VirusTotal: scan statistics unavailable."
        malicious = stats.get("malicious")
        if isinstance(malicious, bool) or not isinstance(malicious, int) or malicious < 0:
            return None, "VirusTotal: scan statistics unavailable."
        return malicious, "VirusTotal: {} malicious detections.".format(malicious)
    except HTTPError as error:
        return None, "VirusTotal: unavailable (HTTP {}).".format(error.code)
    except (URLError, TimeoutError, json.JSONDecodeError) as error:
        return None, "VirusTotal: unavailable ({}).".format(error)


def _detection_points(detections):
    if detections == 0:
        return 0
    if detections <= 3:
        return 15
    if detections <= 10:
        return 40
    if detections <= 25:
        return 70
    return 95


def analyze_file(file_path):
    """Hash a local file and score its extension and optional VirusTotal result."""
    if not os.path.exists(file_path):
        raise FileNotFoundError("File not found: {}".format(file_path))
    if not os.path.isfile(file_path):
        raise ValueError("Path is not a file: {}".format(file_path))

    sha256 = hashlib.sha256()
    with open(file_path, "rb") as local_file:
        while True:
            chunk = local_file.read(4096)
            if not chunk:
                break
            sha256.update(chunk)

    file_hash = sha256.hexdigest()
    extension = os.path.splitext(file_path)[1].lower()
    findings = []
    score = 0

    if extension in RISKY_EXTENSIONS:
        score += 15
        findings.append("Risky executable extension {} (+15).".format(extension))

    api_key = get_api_key("virustotal")
    if api_key:
        detections, reputation_message = _check_virustotal_hash(file_hash, api_key)
        if detections is not None:
            points = _detection_points(detections)
            score += points
            if points:
                findings.append(
                    "{} antivirus detections (+{}).".format(detections, points)
                )
    else:
        reputation_message = "VirusTotal: skipped (API key is not set)."

    score = min(score, 100)
    if score == 0:
        status = "CLEAN"
        recommendation = (
            "No indicators were found; this does not guarantee the file is safe."
        )
    elif score <= 20:
        status = "LOW"
        recommendation = "Risk is low, but verify the file source before opening it."
    elif score <= 50:
        status = "MEDIUM"
        recommendation = "Review the file and its source before opening it."
    elif score <= 80:
        status = "HIGH"
        recommendation = "Do not run the file unless it has been verified."
    else:
        status = "CRITICAL"
        recommendation = "Do not run this file; investigate it further."

    if not findings:
        findings.append("No local risk indicators were found.")

    return {
        "file_path": file_path,
        "size_bytes": os.path.getsize(file_path),
        "extension": extension or "(none)",
        "sha256": file_hash,
        "score": score,
        "status": status,
        "findings": findings,
        "reputation": reputation_message,
        "recommendation": recommendation,
    }


def print_file_report(result):
    print("\n--- File Analysis ---")
    print("File: {}".format(result["file_path"]))
    print("Size: {} bytes".format(result["size_bytes"]))
    print("Extension: {}".format(result["extension"]))
    print("SHA-256: {}".format(result["sha256"]))
    print("Risk score: {}/100".format(result["score"]))
    print("Status: {}".format(result["status"]))
    print("Indicators:")
    for finding in result["findings"]:
        print("  - {}".format(finding))
    print(result["reputation"])
    print("Recommendation: {}".format(result["recommendation"]))
    print("Note: this preliminary check cannot guarantee file safety.")
