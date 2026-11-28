#!/usr/bin/env python3

import os
import secrets
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = PROJECT_ROOT / ".env"
ENV_EXAMPLE = PROJECT_ROOT / ".env.example"


def main() -> int:
    if ENV_FILE.is_symlink():
        print("Error: refusing to write through a .env symlink.", file=sys.stderr)
        return 1

    if not ENV_FILE.exists():
        if not ENV_EXAMPLE.is_file():
            print("Error: .env.example is missing.", file=sys.stderr)
            return 1
        content = ENV_EXAMPLE.read_text(encoding="utf-8")
    else:
        content = ENV_FILE.read_text(encoding="utf-8")

    lines = content.splitlines()
    key_indexes = [
        i for i, line in enumerate(lines)
        if line.strip().startswith("APP_API_KEY=")
    ]

    existing_key = ""
    if key_indexes:
        existing_key = lines[key_indexes[0]].split("=", 1)[1].strip()

    generated = not existing_key or existing_key == "REPLACE_WITH_A_RANDOM_SECRET"

    if generated:
        api_key = secrets.token_hex(32)
        new_lines = []
        inserted = False

        for line in lines:
            if line.strip().startswith("APP_API_KEY="):
                if not inserted:
                    new_lines.append(f"APP_API_KEY={api_key}")
                    inserted = True
            else:
                new_lines.append(line)

        if not inserted:
            new_lines.append(f"APP_API_KEY={api_key}")

        content = "\n".join(new_lines) + "\n"

    temp_file = PROJECT_ROOT / f".env.tmp.{os.getpid()}"

    try:
        fd = os.open(temp_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())

        os.chmod(temp_file, 0o600)
        os.replace(temp_file, ENV_FILE)
        os.chmod(ENV_FILE, 0o600)

    finally:
        if temp_file.exists():
            temp_file.unlink()

    if generated:
        print("Generated a new APP_API_KEY and stored it in .env.")
    else:
        print("Existing APP_API_KEY preserved.")

    print("Environment configuration is ready.")
    print("Permissions: 600 (owner read/write only).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
