import hashlib
import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from api_config import get_api_key
from status_colors import format_status


RISKY_EXTENSIONS = {".exe", ".scr", ".bat", ".sh"}


def _check_virustotal_hash(file_hash, api_key):
    request = Request(
        "https://www.virustotal.com/api/v3/files/" + file_hash,
        headers={"x-apikey": api_key},
    )

    try:
        with urlopen(request, timeout=5) as response:
            data = json.loads(response.read().decode("utf-8"))
        detections = data["data"]["attributes"]["last_analysis_stats"]["malicious"]
        if (
            not isinstance(detections, int)
            or isinstance(detections, bool)
            or detections < 0
        ):
            return None, "VirusTotal: statistik pemindaian tidak tersedia."
        return detections, "VirusTotal: {} deteksi berbahaya.".format(detections)
    except (KeyError, TypeError):
        return None, "VirusTotal: statistik pemindaian tidak tersedia."
    except HTTPError as error:
        return None, "VirusTotal: tidak tersedia (HTTP {}).".format(error.code)
    except (URLError, TimeoutError, json.JSONDecodeError) as error:
        return None, "VirusTotal: tidak tersedia ({}).".format(error)


def _score_detections(detections):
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
    """Hash a local file and check its extension and VirusTotal results."""
    if not os.path.exists(file_path):
        raise FileNotFoundError("File not found: {}".format(file_path))
    if not os.path.isfile(file_path):
        raise ValueError("Path is not a file: {}".format(file_path))

    digest = hashlib.sha256()
    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            digest.update(chunk)

    file_hash = digest.hexdigest()
    extension = os.path.splitext(file_path)[1].lower()
    findings = []
    score = 0

    if extension in RISKY_EXTENSIONS:
        score += 15
        findings.append("Ekstensi file berisiko {} (+15).".format(extension))

    api_key = get_api_key("virustotal")
    if api_key:
        detections, reputation = _check_virustotal_hash(file_hash, api_key)
        if detections is not None:
            points = _score_detections(detections)
            score += points
            if points:
                findings.append(
                    "{} deteksi antivirus (+{}).".format(detections, points)
                )
    else:
        reputation = "VirusTotal: dilewati (API key tidak disetel)."

    score = min(score, 100)
    if score == 0:
        status = "CLEAN"
        recommendation = (
            "Tidak ada indikator pada data yang tersedia; ini bukan jaminan keamanan."
        )
    elif score <= 20:
        status = "LOW"
        recommendation = "Pastikan sumber file tepercaya sebelum membukanya."
    elif score <= 50:
        status = "MEDIUM"
        recommendation = "Periksa file dan sumbernya sebelum membukanya."
    elif score <= 80:
        status = "HIGH"
        recommendation = "Jangan jalankan file sebelum keamanannya dipastikan."
    else:
        status = "CRITICAL"
        recommendation = "Jangan jalankan file ini; lakukan pemeriksaan lebih lanjut."

    if not findings:
        findings.append("Tidak ada indikator risiko lokal yang ditemukan.")

    return {
        "file_path": file_path,
        "size_bytes": os.path.getsize(file_path),
        "extension": extension or "(none)",
        "sha256": file_hash,
        "score": score,
        "status": status,
        "findings": findings,
        "reputation": reputation,
        "recommendation": recommendation,
    }


def print_file_report(result):
    print("\n--- Hasil Analisis File Lokal ---")
    print("File: {}".format(result["file_path"]))
    print("Ukuran: {} byte".format(result["size_bytes"]))
    print("Ekstensi: {}".format(result["extension"]))
    print("SHA-256: {}".format(result["sha256"]))
    print("Skor risiko: {}/100".format(result["score"]))
    print("Status: {}".format(format_status(result["status"])))
    print("Indikator:")
    for finding in result["findings"]:
        print("  - {}".format(finding))
    print("Pemeriksaan reputasi: {}".format(result["reputation"]))
    print("Rekomendasi: {}".format(result["recommendation"]))
    print("Catatan: hasil pemeriksaan awal bukan jaminan keamanan.")
