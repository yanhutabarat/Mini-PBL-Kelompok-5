import sys

from api_config import CONFIG_PATH, api_key_is_set, clear_api_key, set_api_key
from file_analyzer import analyze_file, print_file_report
from url_analyzer import analyze_url, print_url_report


def banner():
    print("=" * 50)
    print("           SAFE DOWNLOAD ADVISOR V1.0")
    print("     Cyber Veritas - Politeknik Negeri Batam")
    print("=" * 50)


def api_setup_menu():
    providers = {
        "1": ("virustotal", "VirusTotal"),
        "2": ("google_safe_browsing", "Google Safe Browsing"),
    }

    while True:
        print("\n--- Pengaturan API Key ---")
        print("API key disimpan tanpa enkripsi di: {}".format(CONFIG_PATH))
        for choice, (provider, name) in providers.items():
            state = "sudah diatur" if api_key_is_set(provider) else "belum diatur"
            print("  {}. Atur {} ({})".format(choice, name, state))
        print("  3. Hapus API key")
        print("  4. Kembali")

        choice = input("Pilih menu: ").strip()
        if choice in providers:
            provider, name = providers[choice]
            key = input(
                "Masukkan API key {} (input terlihat, kosong untuk batal): ".format(
                    name
                )
            )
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
            keys_to_remove = {
                "1": ["virustotal"],
                "2": ["google_safe_browsing"],
                "3": [provider for provider, _ in providers.values()],
            }
            if selection in keys_to_remove:
                for provider in keys_to_remove[selection]:
                    clear_api_key(provider)
                print("API key pilihan dihapus untuk sesi ini.")
            elif selection != "4":
                print("Pilihan tidak valid.")
        elif choice == "4":
            return
        else:
            print("Pilihan tidak valid.")


def main_menu():
    while True:
        banner()
        print("Pilih Menu Analisis:")
        print("  1. Periksa URL (URL Security Analyzer)")
        print("  2. Periksa File Lokal (File Integrity & Hash Checker)")
        print("  3. Pengaturan API Key")
        print("  4. Keluar (Exit)")
        print("-" * 60)
        
        choice = input("Masukkan pilihan (1/2/3/4): ").strip()

        if choice == '1':
            url_target = input("\nMasukkan URL Target (contoh: http://contoh.com/file.exe): ").strip()
            try:
                print_url_report(analyze_url(url_target))
            except ValueError as error:
                print("\n[!] URL tidak valid: {}".format(error))
            
        elif choice == '2':
            file_path = input("\nMasukkan Path File di Linux (contoh: /home/user/Downloads/file.zip): ").strip()
            try:
                print_file_report(analyze_file(file_path))
            except (OSError, ValueError) as error:
                print("\n[!] File tidak dapat diperiksa: {}".format(error))

        elif choice == '3':
            api_setup_menu()

        elif choice == '4':
            print("\n[+] Terima kasih telah menggunakan Safe Download Advisor. Keluar program...")
            sys.exit(0)
        else:
            print("\n[!] Pilihan menu tidak valid. Silakan masukkan angka 1, 2, 3, atau 4.\n")


def to_main_menu():
    banner()
    print("  1. Mulai(Start)")
    print("  2. Keluar(Exit)")
    print("-" * 60)

    banner_choice = input("Masukkan Pilihan (1/2) : ").strip()

    if banner_choice == "1":
        main_menu()

    elif banner_choice == "2":
        print("Terima kasih telah menggunakan Safe Download Advisor.")
        sys.exit(0)

    else:
        print("Pilihan TIDAK VALID!")

to_main_menu()
