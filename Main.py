from api_config import CONFIG_PATH, api_key_is_set, clear_api_key, set_api_key
from audit_logger import AUDIT_LOG_PATH, log_analysis, read_audit_log
from file_analyzer import analyze_file, print_file_report
from status_colors import format_status
from url_analyzer import analyze_url, print_url_report


PROVIDERS = {
    "1": ("virustotal", "VirusTotal"),
    "2": ("google_safe_browsing", "Google Safe Browsing"),
}


def banner():
    print("=" * 50)
    print("           SAFE DOWNLOAD ADVISOR V1.0")
    print("     Cyber Veritas - Politeknik Negeri Batam")
    print("=" * 50)


def api_setup_menu():
    while True:
        print("\n--- Pengaturan API Key ---")
        print("API key disimpan tanpa enkripsi di: {}".format(CONFIG_PATH))
        for choice, (provider, name) in PROVIDERS.items():
            state = "sudah diatur" if api_key_is_set(provider) else "belum diatur"
            print("  {}. Atur {} ({})".format(choice, name, state))
        print("  3. Hapus API key")
        print("  4. Kembali")

        choice = input("Pilih menu: ").strip()
        if choice in PROVIDERS:
            provider, name = PROVIDERS[choice]
            key = input("Masukkan API key {} (kosong untuk batal): ".format(name))
            if key.strip():
                set_api_key(provider, key)
                print("API key {} disimpan dan aktif.".format(name))
            else:
                print("Tidak ada perubahan.")
        elif choice == "3":
            print("  1. Hapus VirusTotal")
            print("  2. Hapus Google Safe Browsing")
            print("  3. Hapus semua")
            print("  4. Batal")
            selection = input("Pilih API key: ").strip()
            providers = {
                "1": ["virustotal"],
                "2": ["google_safe_browsing"],
                "3": [provider for provider, _ in PROVIDERS.values()],
            }
            if selection in providers:
                for provider in providers[selection]:
                    clear_api_key(provider)
                print("API key pilihan dihapus.")
            elif selection != "4":
                print("Pilihan tidak valid.")
        elif choice == "4":
            return
        else:
            print("Pilihan tidak valid.")


def audit_history_menu():
    print("\n--- Riwayat Audit ---")
    print("File log: {}".format(AUDIT_LOG_PATH))
    try:
        entries = read_audit_log()
    except (OSError, RuntimeError) as error:
        print("[!] Riwayat audit tidak dapat dibaca: {}".format(error))
        return

    if not entries:
        print("Belum ada analisis yang tersimpan.")
        return

    for number, entry in enumerate(reversed(entries), start=1):
        print(
            "\n{}. [{}] {} | Skor: {}/100 | Status: {}".format(
            number,
            entry["timestamp"],
            entry["type"],
            entry["score"],
            format_status(entry["status"]),
            )
        )
        print("   Input: {}".format(entry["input"]))
        for finding in entry["findings"]:
            print("   - {}".format(finding))
        for reputation in entry["reputation"]:
            print("   {}".format(reputation))
        if "sha256" in entry:
            print("   Ukuran: {} byte".format(entry["size_bytes"]))
            print("   Ekstensi: {}".format(entry["extension"]))
            print("   SHA-256: {}".format(entry["sha256"]))
        print("   Rekomendasi: {}".format(entry["recommendation"]))


def save_analysis_to_audit(analysis_type, result):
    try:
        log_analysis(analysis_type, result)
    except OSError as error:
        print(
            "\n[!] Analisis berhasil, tetapi riwayat audit gagal disimpan: {}".format(
                error
            )
        )


def main_menu():
    while True:
        banner()
        print("Pilih Menu Analisis:")
        print("  1. Periksa URL")
        print("  2. Periksa File Lokal")
        print("  3. Riwayat Audit")
        print("  4. Pengaturan API Key")
        print("  5. Keluar")
        print("-" * 60)

        choice = input("Masukkan pilihan (1/2/3/4/5): ").strip()
        if choice == "1":
            url = input("\nMasukkan domain atau URL (contoh: google.com): ").strip()
            try:
                result = analyze_url(url)
            except ValueError as error:
                print("\n[!] URL tidak valid: {}".format(error))
            else:
                save_analysis_to_audit("url", result)
                print_url_report(result)
        elif choice == "2":
            path = input("\nMasukkan path file: ").strip()
            try:
                result = analyze_file(path)
            except (OSError, ValueError) as error:
                print("\n[!] File tidak dapat diperiksa: {}".format(error))
            else:
                save_analysis_to_audit("file", result)
                print_file_report(result)
        elif choice == "3":
            audit_history_menu()
        elif choice == "4":
            api_setup_menu()
        elif choice == "5":
            print("\nTerima kasih telah menggunakan Safe Download Advisor.")
            return
        else:
            print("\n[!] Pilihan menu tidak valid.\n")


def to_main_menu():
    banner()
    print("  1. Mulai")
    print("  2. Keluar")
    print("-" * 60)

    choice = input("Masukkan pilihan (1/2): ").strip()
    if choice == "1":
        main_menu()
    elif choice == "2":
        print("Terima kasih telah menggunakan Safe Download Advisor.")
    else:
        print("Pilihan tidak valid.")


if __name__ == "__main__":
    to_main_menu()
