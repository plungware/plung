"""Write the seed corpus of fuzz_frame_parser. Run it after a protocol change:

    python tests/fuzz/make_corpus.py

The files are committed, so nothing runs this during a build. Seeds that the
fuzzer finds later may be added next to these under any other name.
"""

import struct
from pathlib import Path

CORPUS = Path(__file__).parent / "corpus" / "frame_parser"
TOKEN = b"T" * 32  # TOKEN_BYTE in fuzz_frame_parser.c


def frame(kind: int, payload: bytes = b"", version: int = 1) -> bytes:
    return struct.pack(">IBB", len(payload) + 2, version, kind) + payload


HELLO = frame(1, bytes([1, 0, 1, 0]))
AUTH = frame(2, TOKEN)
EXEC = frame(6, struct.pack(">I", 7) + bytes([3, 0, 0, 0, 2]) + b"hi")
PREPARE = frame(4, struct.pack(">I", 8) + b"SELECT 1" + bytes([0, 0]))
CLOSE = frame(9, b"\xff" * 4)

SEEDS = {
    "session": HELLO + AUTH + PREPARE + EXEC + frame(9, struct.pack(">I", 7)) + CLOSE,
    "hello-only": HELLO,
    "hello-no-overlap": frame(1, bytes([2, 0, 2, 1])),
    "hello-inverted": frame(1, bytes([1, 5, 1, 0])),
    "hello-wide": frame(1, b"\x00\x00\xff\xff") + AUTH,
    "auth-wrong": HELLO + frame(2, b"U" * 32),
    "auth-short": HELLO + frame(2, b"T" * 31),
    "auth-twice": HELLO + AUTH + AUTH,
    "exec-before-auth": HELLO + EXEC,
    "exec-first": EXEC,
    "many-frames": (EXEC + PREPARE) * 12,
    "server-types": frame(3, b"\x01\x00" + b"\x00" * 4) + frame(8, b"\x00" * 8),
    "error-from-client": frame(10, b"\x00\x0a\x00\x00\x00" + b"\xff" * 4),
    "unknown-type": frame(11) + frame(0) + frame(255),
    "bad-version": frame(6, b"abc", version=2),
    "length-zero": struct.pack(">I", 0) + b"\x01\x06",
    "length-one": struct.pack(">I", 1) + b"\x01\x06",
    "length-cap": struct.pack(">I", 1 << 20) + b"\x01\x06" + b"x" * 32,
    "length-cap-plus-one": struct.pack(">I", (1 << 20) + 1) + b"\x01\x06",
    "length-max": b"\xff" * 4 + b"\x01\x06",
    "truncated-head": HELLO[:3],
    "truncated-payload": EXEC[:-1],
    "empty": b"",
}


def main() -> None:
    CORPUS.mkdir(parents=True, exist_ok=True)
    for name, stream in SEEDS.items():
        # First byte: 0 = large reads, anything else = small, uneven ones.
        for suffix, cuts in (("whole", 0), ("cut", 23)):
            (CORPUS / f"{name}-{suffix}").write_bytes(bytes([cuts]) + stream)


if __name__ == "__main__":
    main()
