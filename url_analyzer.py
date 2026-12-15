import base64
import ipaddress
import json
import os
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from api_config import get_api_key
from status_colors import format_status


BAD_EXTENSIONS = {".exe", ".msi", ".scr", ".bat", ".cmd", ".com", ".sh"}


def get_json(request):
    response = urlopen(request, timeout=5)
    try:
        return json.loads(response.read().decode("utf-8"))
    finally:
        response.close()


def check_virustotal(url, api_key):
    encoded_url = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    request = Request(
        "https://www.virustotal.com/api/v3/urls/" + encoded_url,
        headers={"x-apikey": api_key},
    )

    try:
        data = get_json(request)
        stats = data["data"]["attributes"]["last_analysis_stats"]
        malicious = stats["malicious"]
        if (
            not isinstance(malicious, int)
            or isinstance(malicious, bool)
            or malicious < 0
        ):
            return None, "scan statistics unavailable"
        if malicious > 0:
            return True, "detected by {} engines".format(malicious)
        return False, "no detections"
    except (KeyError, TypeError):
        return None, "scan statistics unavailable"
    except HTTPError as error:
        return None, "unavailable (HTTP {})".format(error.code)
    except (URLError, TimeoutError, json.JSONDecodeError) as error:
        return None, "unavailable ({})".format(error)


def check_google(url, api_key):
    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + api_key
    body = {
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
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        data = get_json(request)
        if not isinstance(data, dict):
            return None, "scan statistics unavailable"
        matches = data.get("matches", [])
        if not isinstance(matches, list):
            return None, "scan statistics unavailable"
        if matches:
            return True, "threat match found"
        return False, "no match found"
    except HTTPError as error:
        return None, "unavailable (HTTP {})".format(error.code)
    except (URLError, TimeoutError, json.JSONDecodeError) as error:
        return None, "unavailable ({})".format(error)


def validate_url(url):
    if not isinstance(url, str) or not url:
        raise ValueError("Masukkan URL lengkap yang diawali http:// atau https://.")
    if url != url.strip():
        raise ValueError("URL tidak boleh diawali atau diakhiri spasi.")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError("URL tidak boleh mengandung spasi atau karakter kontrol.")
    if "\\" in url:
        raise ValueError("URL tidak boleh mengandung karakter backslash.")
    if re.search(r"%(?![0-9A-Fa-f]{2})", url):
        raise ValueError("URL mengandung escape persen yang tidak valid.")

    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        raise ValueError("Format URL atau port tidak valid.")

    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Masukkan URL lengkap yang diawali http:// atau https://.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL tidak boleh mengandung nama pengguna atau password.")
    if parsed.netloc.endswith(":"):
        raise ValueError("Port URL tidak boleh kosong.")

    hostname = parsed.hostname.rstrip(".")
    if not hostname:
        raise ValueError("Nama host URL tidak valid.")

    try:
        ipaddress.ip_address(hostname)
        return parsed, True
    except ValueError:
        pass

    if ":" in hostname or hostname.replace(".", "").isdigit():
        raise ValueError("Alamat IP pada URL tidak valid.")

    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Nama host URL tidak valid.")

    for label in hostname.split("."):
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(ch.isalnum() or ch == "-" for ch in label)
        ):
            raise ValueError("Nama host URL tidak valid.")

    if len(hostname) > 253:
        raise ValueError("Nama host URL tidak valid.")
    return parsed, False


def normalize_url(url):
    if not isinstance(url, str):
        return url
    if re.match(r"(?i)^https?://", url) or "://" in url:
        return url
    return "https://" + url


def analyze_url(url):
    url = normalize_url(url)
    parsed, is_ip = validate_url(url)
    score = 0
    findings = []

    if is_ip:
        score += 20
        findings.append("Menggunakan alamat IP langsung (+20).")

    extension = os.path.splitext(parsed.path.lower())[1]
    if extension in BAD_EXTENSIONS:
        score += 15
        findings.append("Ekstensi file berisiko {} (+15).".format(extension))

    if parsed.scheme.lower() == "http":
        score += 15
        findings.append("Menggunakan HTTP tanpa enkripsi (+15).")

    reputation_checks = []
    threat_detected = False

    key = get_api_key("virustotal")
    if key:
        detected, message = check_virustotal(url, key)
        reputation_checks.append("VirusTotal: {}".format(message))
        if detected:
            threat_detected = True
    else:
        reputation_checks.append("VirusTotal: dilewati (API key tidak disetel).")

    key = get_api_key("google_safe_browsing")
    if key:
        detected, message = check_google(url, key)
        reputation_checks.append("Google Safe Browsing: {}".format(message))
        if detected:
            threat_detected = True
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
        recommendation = "Tidak ada indikator yang ditemukan; hasil ini bukan jaminan aman."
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
    print("Status: {}".format(format_status(result["status"])))
    print("Indikator:")
    for finding in result["findings"]:
        print("  - {}".format(finding))
    print("Pemeriksaan reputasi:")
    for check in result["reputation_checks"]:
        print("  - {}".format(check))
    print("Rekomendasi: {}".format(result["recommendation"]))
    print("Catatan: hasil pemeriksaan awal bukan jaminan keamanan.")
