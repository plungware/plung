"""Look for secrets in the archives of `docker save` and of a build context.

    find_secrets.py ARCHIVE...

Names every file that is called like a secret of plung, or that has the content of
one: base64 of 32 bytes, or a private key. Archives in an archive are searched as
well, so a file that a later layer deletes is found, too. Exits 1 if there is one.
"""

import io
import re
import sys
import tarfile

NAME = re.compile(
    r"token|master_?key|\.key$|\.pem$|\.env$|\.db(-\w+|\..+)?$|id_(rsa|ed25519)", re.I
)
#: Not a part of something longer, such as the last line of a certificate.
KEY = re.compile(
    rb"(?<![A-Za-z0-9+/=_-])(?<![A-Za-z0-9+/]\n)[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])"
)
PRIVATE = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----")
#: A key in a program or a library would be part of the source.
TEXT_LIMIT = 1 << 20


def search(stream, path, found):
    """Adds (file, reason) to `found`. Returns the number of files."""
    count = 0
    with tarfile.open(fileobj=stream) as archive:
        for member in archive:
            if not member.isfile():
                continue
            count += 1
            name = f"{path}{member.name}"
            if NAME.search(member.name.rpartition("/")[2]):
                found.append((name, "its name"))
            data = archive.extractfile(member).read()
            if not path and (data[257:262] == b"ustar" or data[:2] == b"\x1f\x8b"):
                count += search(io.BytesIO(data), f"{name}: ", found)
            elif len(data) < TEXT_LIMIT and b"\0" not in data:
                if KEY.search(data):
                    found.append((name, "base64 of 32 bytes"))
                if PRIVATE.search(data):
                    found.append((name, "a private key"))
    return count


def main():
    found = []
    for path in sys.argv[1:]:
        with open(path, "rb") as stream:
            count = search(stream, "", found)
        print(f"{path}: {count} files")
        assert count, "nothing to search"
    for name, reason in found:
        print(f"looks like a secret, because of {reason}: {name}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
