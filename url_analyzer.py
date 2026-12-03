import base64
import ipaddress
import json
import os
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from api_config import get_api_key


RISKY_EXTENSIONS = {".exe", ".msi", ".scr", ".bat", ".sh"}


def _request_json(request):
    with urlopen(request, timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


def _check_virustotal(url, api_key):
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    request = Request(
        "https://www.virustotal.com/api/v3/urls/" + url_id,
        headers={"x-apikey": api_key},
    )
    try:
        data = _request_json(request)
        if not isinstance(data, dict):
            return None, "scan statistics unavailable"
        file_data = data.get("data")
        if not isinstance(file_data, dict):
            return None, "scan statistics unavailable"
        attributes = file_data.get("attributes")
        if not isinstance(attributes, dict):
            return None, "scan statistics unavailable"
        stats = attributes.get("last_analysis_stats")
        if not isinstance(stats, dict):
            return None, "scan statistics unavailable"
        malicious = stats.get("malicious")
        if isinstance(malicious, bool) or not isinstance(malicious, int) or malicious < 0:
            return None, "scan statistics unavailable"
        return malicious > 0, "detected by {} engines".format(malicious)
    except HTTPError as error:
        return None, "unavailable (HTTP {})".format(error.code)
    except (URLError, TimeoutError, json.JSONDecodeError) as error:
        return None, "unavailable ({})".format(error)


def _validate_url(url):
    if not isinstance(url, str) or not url or url != url.strip():
        raise ValueError("Masukkan URL lengkap yang diawali http:// atau https://.")
    if any(character.isspace() or ord(character) < 32 for character in url):
        raise ValueError("URL tidak boleh mengandung spasi atau karakter kontrol.")
    if re.search(r"%(?![0-9A-Fa-f]{2})", url):
        raise ValueError("URL mengandung escape persen yang tidak valid.")

    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as error:
        raise ValueError("Format URL atau port tidak valid.") from error

    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Masukkan URL lengkap yang diawali http:// atau https://.")
    authority = parsed.netloc.rsplit("@", 1)[-1]
    if authority.endswith(":"):
        raise ValueError("Port URL tidak boleh kosong.")
    if port is not None and not 0 <= port <= 65535:
        raise ValueError("Port URL harus berada di antara 0 dan 65535.")

    hostname = parsed.hostname
    if hostname.endswith("."):
        hostname = hostname[:-1]
    try:
        ipaddress.ip_address(hostname)
        return parsed, True
    except ValueError:
        if ":" in hostname or re.fullmatch(r"[0-9.]+", hostname):
            raise ValueError("Alamat IP pada URL tidak valid.")

    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError("Nama host URL tidak valid.") from error

    labels = ascii_hostname.split(".")
    if len(ascii_hostname) > 253 or any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or any(not (character.isalnum() or character == "-") for character in label)
        for label in labels
    ):
        raise ValueError("Nama host URL tidak valid.")
    return parsed, False


def _check_google_safe_browsing(url, api_key):
    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find?key="
        + api_key
    )
    payload = {
        "client": {"clientId": "safe-download-advisor", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    request = Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        data = _request_json(request)
        matches = data.get("matches", [])
        return bool(matches), "threat match found" if matches else "no match found"
    except HTTPError as error:
        return None, "unavailable (HTTP {})".format(error.code)
    except (URLError, TimeoutError, json.JSONDecodeError) as error:
        return None, "unavailable ({})".format(error)


def analyze_url(url):
    """Check URL structure and optionally query configured reputation services."""
    parsed, uses_ip_address = _validate_url(url)

    score = 0
    findings = []

    if uses_ip_address:
        score += 20
        findings.append("Menggunakan alamat IP langsung (+20).")

    extension = os.path.splitext(parsed.path.lower())[1]
    if extension in RISKY_EXTENSIONS:
        score += 15
        findings.append("Ekstensi file berisiko {} (+15).".format(extension))

    if parsed.scheme.lower() == "http":
        score += 15
        findings.append("Menggunakan HTTP tanpa enkripsi (+15).")

    reputation_checks = []
    threat_detected = False

    virustotal_key = get_api_key("virustotal")
    if virustotal_key:
        detected, message = _check_virustotal(url, virustotal_key)
        reputation_checks.append("VirusTotal: {}".format(message))
        threat_detected = threat_detected or detected is True
    else:
        reputation_checks.append("VirusTotal: dilewati (API key tidak disetel).")

    google_key = get_api_key("google_safe_browsing")
    if google_key:
        detected, message = _check_google_safe_browsing(url, google_key)
        reputation_checks.append("Google Safe Browsing: {}".format(message))
        threat_detected = threat_detected or detected is True
    else:
        reputation_checks.append(
            "Google Safe Browsing: dilewati (API key tidak disetel)."
        )

    if threat_detected:
        score += 50
        findings.append("URL terdeteksi oleh layanan keamanan (+50).")

    score = min(score, 100)
    if score == 0:
        status = "CLEAN"
        recommendation = (
            "Tidak ada indikator yang ditemukan; ini bukan jaminan URL sepenuhnya aman."
        )
    elif score <= 20:
        status = "LOW"
        recommendation = "Risiko rendah, tetapi tetap pastikan sumber URL tepercaya."
    elif score <= 49:
        status = "MEDIUM"
        recommendation = "Konfirmasi sumber URL sebelum melanjutkan."
    elif score <= 80:
        status = "HIGH"
        recommendation = "Batalkan unduhan jika sumber URL tidak dapat dipastikan."
    else:
        status = "CRITICAL"
        recommendation = "Jangan lanjutkan unduhan atau membuka URL ini."

    if not findings:
        findings.append("Tidak ada indikator struktural yang ditemukan.")

    return {
        "url": url,
        "score": score,
        "status": status,
        "findings": findings,
        "recommendation": recommendation,
        "reputation_checks": reputation_checks,
    }


def print_url_report(result):
    print("\n--- Hasil Analisis URL ---")
    print("URL: {}".format(result["url"]))
    print("Skor risiko: {}/100".format(result["score"]))
    print("Status: {}".format(result["status"]))
    print("Indikator:")
    for finding in result["findings"]:
        print("  - {}".format(finding))
    print("Pemeriksaan reputasi:")
    for check in result["reputation_checks"]:
        print("  - {}".format(check))
    print("Rekomendasi: {}".format(result["recommendation"]))
    print("Catatan: hasil pemeriksaan awal bukan jaminan keamanan.")
