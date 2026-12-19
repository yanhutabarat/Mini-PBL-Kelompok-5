
import unittest
import sys
import time
from pathlib import Path
from datetime import datetime
from io import StringIO

BASE_DIR = Path(__file__).resolve().parent
REPORT_FILE = BASE_DIR / "hasil_automated_testing.txt"


def main():
    print("=" * 60)
    print(" AUTOMATED TESTING - SAFE DOWNLOAD ADVISOR")
    print(" KELOMPOK 5 - CYBER VERITAS")
    print("=" * 60)

    loader = unittest.defaultTestLoader

    suite = loader.discover(
        start_dir=str(BASE_DIR),
        pattern="test_*.py",
        top_level_dir=str(BASE_DIR)
    )

    total = suite.countTestCases()

    if total == 0:
        print("Tidak ada file pengujian ditemukan!")
        return 2

    print(f"Jumlah test ditemukan: {total}")
    print("Pengujian dimulai...\n")

    output = StringIO()
    runner = unittest.TextTestRunner(
        stream=output,
        verbosity=2
    )

    start = time.perf_counter()
    result = runner.run(suite)
    duration = time.perf_counter() - start

    detail = output.getvalue()
    print(detail)

    passed = result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped)

    summary = f"""
============================================================
HASIL AUTOMATED TESTING - SAFE DOWNLOAD ADVISOR
============================================================
Waktu       : {datetime.now().astimezone().isoformat(timespec='seconds')}
Python      : {sys.version.split()[0]}
Total Test  : {result.testsRun}
Passed      : {passed}
Failed      : {len(result.failures)}
Error       : {len(result.errors)}
Skipped     : {len(result.skipped)}
Durasi      : {duration:.2f} detik

DETAIL:
{detail}
============================================================
"""

    REPORT_FILE.write_text(summary, encoding="utf-8")

    print(summary)
    print(f"Laporan disimpan di: {REPORT_FILE}")

    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
