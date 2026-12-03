"""Remove secrets from an OPNsense configuration backup before committing it.

Usage: python scrub_config.py config-YYYY-MM-DD.xml [config-scrubbed.xml]

The raw backup stays local (ignored by git); only the scrubbed copy is committed.
After scrubbing, the copy is checked for anything that still looks like a secret
(password hashes, PEM blocks). Only tag names and line numbers are printed, never
values. If something is found, the exit code is 1 and the copy must not be committed.
"""
import re
import sys

# Fields that hold password hashes, private keys, certificates or API secrets.
SECRET_TAGS = [
    "password", "bcrypt-hash", "sha512-hash", "prv", "crt", "csr", "key", "secret",
    "apikeys", "authorizedkeys", "otp_seed", "psk", "pre-shared-key",
    "privkey", "privatekey", "tunable_secret",
    "passwd", "auth_pass", "bindpw", "ldap_bindpw", "radius_secret",
]

# Values that look like secrets wherever they appear.
LEFTOVER_PATTERNS = {
    "bcrypt or crypt hash": re.compile(r"\$(2[aby]|5|6)\$[./A-Za-z0-9$]{20,}"),
    "PEM block": re.compile(r"-----BEGIN [A-Z ]+-----"),
}


def scrub(text):
    count = 0
    for tag in SECRET_TAGS:
        pattern = re.compile(rf"<{re.escape(tag)}>(.+?)</{re.escape(tag)}>", re.DOTALL)
        text, n = pattern.subn(f"<{tag}>REDACTED</{tag}>", text)
        count += n
    return text, count


def leftovers(text):
    """(line number, kind) of every value that still looks like a secret."""
    found = []
    for number, line in enumerate(text.splitlines(), start=1):
        for kind, pattern in LEFTOVER_PATTERNS.items():
            if pattern.search(line):
                found.append((number, kind))
    return found


def main():
    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else "config-scrubbed.xml"
    with open(src, encoding="utf-8") as f:
        text = f.read()
    text, count = scrub(text)
    with open(dst, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"{count} secret fields redacted, written to {dst}")
    found = leftovers(text)
    if found:
        for number, kind in found:
            print(f"possible secret left: line {number} ({kind})")
        print("do not commit this file")
        sys.exit(1)
    print("check: no password hash or PEM block left")


if __name__ == "__main__":
    main()
