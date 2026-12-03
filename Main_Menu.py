

import sys
import os

def banner():
    print("=" * 50)
    print("           SAFE DOWNLOAD ADVISOR V1.0")
    print("     Cyber Veritas - Politeknik Negeri Batam")
    print("=" * 50)


def main_menu():
    while True:
        banner()
        print("Pilih Menu Analisis:")
        print("  1. Periksa URL (URL Security Analyzer)")
        print("  2. Periksa File Lokal (File Integrity & Hash Checker)")
        print("  3. Keluar (Exit)")
        print("-" * 60)
        
        choice = input("Masukkan pilihan (1/2/3): ").strip()

        if choice == '1':
            url_target = input("\nMasukkan URL Target (contoh: http://contoh.com/file.exe): ").strip()
            print(f"[*] Menjalankan analisis untuk URL: {url_target}")
            
        elif choice == '2':
            file_path = input("\nMasukkan Path File di Linux (contoh: /home/user/Downloads/file.zip): ").strip()
            print(f"[*] Menjalankan analisis untuk file: {file_path}")
            
        elif choice == '3':
            print("\n[+] Terima kasih telah menggunakan Safe Download Advisor. Keluar program...")
            sys.exit(0)
        else:
            print("\n[!] Pilihan menu tidak valid. Silakan masukkan angka 1, 2, atau 3.\n")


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