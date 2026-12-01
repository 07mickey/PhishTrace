"""
PhishTrace Automated Test Suite Runner
Member 4: DSA Algorithm Developer & Evaluation Engineer

Executes all compiled C++ test executables and reports status.
"""

import os
import sys
import subprocess
from pathlib import Path

def main():
    base_dir = Path(__file__).resolve().parent.parent
    bin_dir = base_dir / "bin"
    build_dir = base_dir / "build"

    test_names = [
        ("Trie Pattern Matching Unit Tests", "test_trie"),
        ("Hash Table Lookup Unit Tests", "test_hash_lookup"),
        ("Levenshtein Edit Distance Unit Tests", "test_edit_distance"),
        ("Combined Engine Integration Tests", "test_integration"),
        ("Percent-Decoding & Character Safety Unit Tests", "test_percent_decoding")
    ]

    tests = []
    for desc, binary_base in test_names:
        # Check build directory first (native build), then bin directory
        candidates = [
            build_dir / binary_base,
            bin_dir / binary_base,
            build_dir / f"{binary_base}.exe",
            bin_dir / f"{binary_base}.exe",
        ]
        found = None
        for cand in candidates:
            if cand.exists() and (os.access(cand, os.X_OK) or cand.suffix == ".exe"):
                found = cand
                break
        if not found:
            # Fallback to candidate 0 for reporting
            found = build_dir / binary_base
        tests.append((desc, found))

    print("======================================================================")
    print(" Running PhishTrace DSA Engine Complete Automated Test Suite")
    print("======================================================================")

    all_passed = True
    passed_count = 0

    for name, test_path in tests:

        if not test_path.exists():
            print(f"[FAIL] Missing test executable: {test_path}")
            all_passed = False
            continue

        print(f"\n--> Running {name} ({test_path.name})...")
        proc = subprocess.run([str(test_path)], capture_output=True, text=True)
        print(proc.stdout.strip())
        if proc.returncode != 0:
            print(f"[FAILED] {name} exited with code {proc.returncode}")
            if proc.stderr:
                print(proc.stderr.strip())
            all_passed = False
        else:
            print(f"[SUCCESS] {name} PASSED.")
            passed_count += 1

    print("\n======================================================================")
    print(f" Summary: {passed_count}/{len(tests)} test suites passed.")
    print("======================================================================")

    if not all_passed:
        sys.exit(1)

if __name__ == "__main__":
    main()
