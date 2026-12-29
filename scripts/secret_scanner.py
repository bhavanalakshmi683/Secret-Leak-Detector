
import os
import re
import sys

# Patterns used to identify possible leaked secrets
SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{20,}",
    "Generic Secret": (
        r"""(?i)(?:password|api_key|secret|access_token)"""
        r"""\s*[:=]\s*['"][^'"\s]{8,}['"]"""
    )
}

# Directories that should not be scanned
IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules"
}

# Files that should not be scanned
IGNORED_FILES = {
    "secret_scanner.py"
}

def scan_file(file_path):
    findings = []

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
            for line_number, line in enumerate(file, start=1):
                for secret_type, pattern in SECRET_PATTERNS.items():
                    if re.search(pattern, line):
                        findings.append((line_number, secret_type))

    except (OSError, UnicodeError):
        pass

    return findings


def scan_repository():
    print("Starting Secret Leak Detector...\n")

    total_findings = 0

    for root, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]

        for filename in files:
            if filename in IGNORED_FILES:
                continue

            file_path = os.path.join(root, filename)

            findings = scan_file(file_path)

            for line_number, secret_type in findings:
                print(
                    f"[SECRET FOUND] {file_path}:"
                    f"{line_number} - {secret_type}"
                )
                total_findings += 1

    print("\nScan completed.")

    if total_findings > 0:
        print(f"Found {total_findings} possible secret(s).")
        sys.exit(1)
    else:
        print("No possible secrets found.")
        sys.exit(0)


if __name__ == "__main__":
    scan_repository()
