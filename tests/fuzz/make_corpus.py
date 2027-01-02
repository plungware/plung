"""Write the seed corpora of the fuzz targets. Run it after a change of a format:

    python tests/fuzz/make_corpus.py

The files are committed. Inputs that the fuzzer found are added next to them
under any other name, see README.md. A test runs this with --check: every seed
must be up to date, and no target may have the same input twice.
"""

import struct
import sys
from pathlib import Path

CORPUS = Path(__file__).parent / "corpus"
MAX_LEN = 4096  # -max_len of the runs in CI
TOKEN = b"T" * 32  # TOKEN_BYTE in fuzz_frame_parser.c


def frame(kind: int, payload: bytes = b"", version: int = 1) -> bytes:
    return struct.pack(">IBB", len(payload) + 2, version, kind) + payload


HELLO = frame(1, bytes([1, 0, 1, 0]))
AUTH = frame(2, TOKEN)
EXEC = frame(6, struct.pack(">I", 7) + bytes([3, 0, 0, 0, 2]) + b"hi")
PREPARE = frame(4, struct.pack(">I", 8) + b"SELECT 1" + bytes([0, 0]))
CLOSE = frame(9, b"\xff" * 4)
# Requests of plungctl, from version 1.1 on, and an answer: plung_control.h.
COLUMN = b"\x03" + struct.pack(">I", 5) + b"t.ssn"
START = b"\x02\x01" + struct.pack(">I", 500) + COLUMN + b"P" * 32
STOP = b"\x03" + b"P" * 32
ANSWER = (
    b"\x00" + b"C" * 16 + b"\x04\x01" + struct.pack(">Q", 1234)
    + struct.pack(">H", 1) + COLUMN + b"\x04\x01" + struct.pack(">4Q", 2, 100, 9000, 2)
    + struct.pack(">H", 2) + struct.pack(">HqHq", 0, 7, 0, -1)
)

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
    "unknown-type": frame(13) + frame(0) + frame(255),
    "bad-version": frame(6, b"abc", version=2),
    "length-zero": struct.pack(">I", 0) + b"\x01\x06",
    "length-one": struct.pack(">I", 1) + b"\x01\x06",
    "length-cap": struct.pack(">I", 1 << 20) + b"\x01\x06" + b"x" * 32,
    "length-cap-plus-one": struct.pack(">I", (1 << 20) + 1) + b"\x01\x06",
    "length-max": b"\xff" * 4 + b"\x01\x06",
    "truncated-head": HELLO[:3],
    "truncated-payload": EXEC[:-1],
    "empty": b"",
    "control": frame(1, bytes([1, 0, 1, 1])) + AUTH + frame(11, b"\x01") + frame(11, START),
    "control-1-0": HELLO + AUTH + frame(11, b"\x01"),
    "control-frames": frame(11, STOP) + frame(12, ANSWER),
    "control-status": b"\x01",
    "control-start": START,
    "control-stop": STOP,
    "control-answer": ANSWER,
}


# SQL text and column map.
STATEMENTS = {
    "select": ("SELECT id, ssn, email FROM users WHERE email = ? AND id > ?", ""),
    "select-map": ("SELECT id, ssn FROM users", "-,users.ssn"),
    "select-star": ("SELECT * FROM users ORDER BY id DESC LIMIT ? OFFSET 1", ""),
    "select-in": ("SELECT id FROM users WHERE email IN (?, ?2, :x) OR ssn IS NULL", ""),
    "select-random": ("SELECT id FROM users WHERE ssn = ?", ""),
    "select-expression": ("SELECT upper(ssn), length(notes) FROM users", ""),
    "select-group": ("SELECT email, count(*) FROM users GROUP BY email HAVING count(*) > 0", ""),
    "select-join": ("SELECT p.a, u.ssn FROM plain AS p JOIN users AS u ON p.a = u.id",
                    "-,users.ssn"),
    "select-using": ("SELECT p.a FROM plain p JOIN (SELECT id AS a FROM users) USING (a)", ""),
    "select-view": ("SELECT * FROM v_all", "-,-,users.ssn,users.email,users.notes"),
    "select-cte": ("WITH t(x) AS (SELECT ssn FROM users) SELECT x FROM t", "users.ssn"),
    "select-sub": ("SELECT (SELECT ssn FROM users LIMIT 1), a FROM plain", "users.ssn,-"),
    "select-union": ("SELECT ssn FROM users UNION ALL SELECT b FROM plain", "users.ssn"),
    "recursive": ("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<99) "
                  "SELECT i FROM n", ""),
    "insert": ("INSERT INTO users(name, ssn, email) VALUES (?, ?, ?), ('x', NULL, ?2)", ""),
    "insert-map": ("INSERT INTO users(ssn, notes) VALUES (?, ?)", "users.ssn,users.notes"),
    "insert-all": ("INSERT INTO users VALUES (?, ?, ?, ?, ?) RETURNING ssn, *", ""),
    "insert-select": ("INSERT INTO users(ssn) SELECT b FROM plain", "users.ssn"),
    "insert-literal": ("INSERT INTO users(ssn) VALUES ('123')", ""),
    "insert-upsert": ("INSERT INTO secrets VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = ?", ""),
    "insert-trigger": ("INSERT INTO watched(a) VALUES (?)", "watched.a"),
    "insert-touch": ("INSERT INTO plain(a) VALUES (7)", ""),
    "replace": ("REPLACE INTO secrets(k, v) VALUES (?, ?)", "secrets.k,secrets.v"),
    "update": ("UPDATE users SET ssn = ?, name = name || 'x' WHERE id = ?", ""),
    "update-map": ("UPDATE users SET ssn = ?, email = ? WHERE id = ?", "users.ssn,users.email,-"),
    "update-column": ("UPDATE users SET ssn = email", ""),
    "update-from": ("UPDATE users SET ssn = b FROM plain", "users.ssn"),
    "delete": ("DELETE FROM users WHERE email <> ? RETURNING email", ""),
    "create": ("CREATE TABLE made AS SELECT ssn FROM users", "users.ssn"),
    "create-view": ("CREATE VIEW made AS SELECT ssn AS a FROM users", ""),
    "create-trigger": ("CREATE TRIGGER made AFTER UPDATE ON plain BEGIN UPDATE users SET ssn = "
                       "NEW.b; END", ""),
    "create-index": ("CREATE INDEX made ON users(email, name)", ""),
    "alter": ("ALTER TABLE users RENAME COLUMN ssn TO other", ""),
    "alter-add": ("ALTER TABLE users ADD COLUMN extra TEXT DEFAULT 'x'", ""),
    "drop": ("DROP TABLE users", ""),
    "begin": ("BEGIN IMMEDIATE", ""),
    "pragma": ("PRAGMA table_info(users)", ""),
    "schema": ("SELECT sql FROM sqlite_schema", ""),
    "own-table": ("SELECT * FROM plunged_policy", ""),
    "attach": ("ATTACH DATABASE 'x' AS y", ""),
    "lexer": ("SELECT /* c */ \"a\"\"b\", [a], `a`, x'00ff', 0x1F, 1e5, .5, 'it''s' -- c\nFROM plain",
              ""),
    "two": ("SELECT 1; DROP TABLE plain", ""),
    "empty-name": ("SELECT ssn FROM``OFFSET", ""),
    "rollback": ("INSERT OR ROLLBACK INTO users(id) VALUES (1)", ""),
}
SEQUENCES = {
    "view-then-select": ["create-view", ("SELECT a FROM made", "users.ssn")],
    "add-then-insert": ["alter-add", "insert-all", "select-star"],
    "index-then-search": ["create-index", "select", "update", "select-star"],
    "trigger-then-write": ["create-trigger", ("UPDATE plain SET b = ?", "")],
    "table-then-write": [("CREATE TABLE made(ssn, x UNIQUE)", ""),
                         ("INSERT INTO made VALUES (?, ?)", ""),
                         ("INSERT INTO made SELECT * FROM made", "")],
}


def statement(item) -> bytes:
    sql, columns = STATEMENTS[item] if isinstance(item, str) else item
    return sql.encode() + (b"\x00" + columns.encode() if columns else b"")


def text(value: str) -> bytes:
    return bytes([len(value)]) + value.encode()


def row(table: str, column: str, kind=1, mode=1, algo=1, key=1) -> bytes:
    return bytes([0, kind, mode, algo, key]) + text(table) + text(column) + text("")


# Changes to the stored policy, see apply() in fuzz_policy_loader.c.
CHANGES = {
    "none": b"",
    "add-random": row("t", "d"),
    "add-other-cipher": row("t", "d", algo=2),
    "add-deterministic": row("t", "d", mode=2, algo=3, key=2),
    "add-plaintext": row("u", "x", mode=0, algo=0, key=0),
    "plaintext-with-key": row("t", "a", mode=0),
    "wrong-algorithm": row("t", "a", algo=3),
    "missing-key": row("t", "a", key=9),
    "unknown-kind": row("t", "a", kind=2),
    "unknown-mode": row("t", "a", mode=3),
    "own-table": row("plunged_meta", "value"),
    "capitals": row("T", "a"),
    "empty-name": row("", "a"),
    "delete": bytes([1]) + text("a"),
    "delete-all": b"".join(bytes([1]) + text(c) for c in "abc"),
    "ring-kind": bytes([2, 2]) + text("x"),
    "ring-data": bytes([2, 1]) + text("PLKR"),
    "ring-version": bytes([3, 4, 9]),
    "ring-byte": bytes([3, 40, 1]),
    "ring-count": bytes([3, 6, 63]),
    "schema-version": bytes([4]) + text("schema_version") + bytes([2]),
    "policy-version": bytes([4]) + text("policy_version") + bytes([7]),
    "negative-version": bytes([4]) + text("policy_version") + bytes([255]),
    "version-type": bytes([5]) + text("policy_version") + text("7"),
    "seal": bytes([5]) + text("policy_seal") + text("0" * 32),
    "no-seal": bytes([6]) + text("policy_seal"),
    "new-entry": bytes([4]) + text("future") + bytes([1]),
}


def field(tag: int, value) -> bytes:
    content = struct.pack(">Q", value) if isinstance(value, int) else value
    return struct.pack(">BH", tag, len(content)) + content


def entry(seq: int, metadata: bytes, kind: int = 1) -> bytes:
    return bytes([0, seq, kind, len(metadata)]) + metadata


DROPPED = field(8, 2) + field(9, b"\x00" * 32)
# Changes to an audit log of six entries, see apply() in fuzz_audit_log.c.
AUDIT_CHANGES = {
    "none": b"",
    "fields": entry(3, field(1, 7) + field(2, 0) + field(3, b"t.c") + field(4, 1) + field(5, 1)
                    + field(6, 40) + field(7, 2), 6),
    "next": entry(7, field(1, 7)),
    "unknown-event": entry(6, field(200, b"later"), 99),
    "unknown-field": entry(6, field(1, 1) + field(200, b"") + field(1, 2)),
    "cut-head": entry(4, b"\x01\x00"),
    "cut-field": entry(4, b"\x01\x00\x08abc"),
    "short-number": entry(4, field(1, b"\x01")),
    "large-number": entry(4, field(1, 1 << 32) + field(5, 256)),
    "column-with-zero": entry(4, field(3, b"a\x00b")),
    "column-too-long": entry(4, field(3, b"c" * 250)),
    "oldest-gone": bytes([1, 1, 1, 2]),
    "oldest-gone-with-marker": bytes([1, 1, 1, 2]) + entry(6, DROPPED, 10) + bytes([6, 6, 2]),
    "gap": bytes([1, 4]),
    "newest-gone": bytes([1, 6]),
    "all-gone": b"".join(bytes([1, i]) for i in range(1, 7)),
    # Nobody can tell this from the log of a new database.
    "like-a-new-log": b"".join(bytes([1, i]) for i in range(1, 7)) + bytes([5, 32]) + bytes(32),
    "changed-hash": bytes([2, 4, 31, 1]),
    "changed-link": bytes([3, 4, 0, 255]),
    "short-hash": bytes([4, 4, 5]) + b"short",
    "other-head": bytes([5, 32]) + b"h" * 32,
    "short-head": bytes([5, 3]) + b"abc",
    "highest-number": bytes([7, 6, 0]),
    "negative-number": bytes([7, 1, 1]),
}


# Messages of TLS 1.3 (RFC 8446) for fuzz_tls.c, and changes of a real conversation.


def record(kind: int, payload: bytes, version: int = 0x0303) -> bytes:
    return struct.pack(">BHH", kind, version, len(payload)) + payload


def extension(kind: int, payload: bytes) -> bytes:
    return struct.pack(">HH", kind, len(payload)) + payload


def client_hello(*extensions: bytes, suites: bytes = b"\x13\x02\x13\x01") -> bytes:
    body = b"\x03\x03" + b"R" * 32 + b"\x00" + struct.pack(">H", len(suites)) + suites + b"\x01\x00"
    joined = b"".join(extensions)
    body += struct.pack(">H", len(joined)) + joined
    return b"\x01" + len(body).to_bytes(3, "big") + body


VERSIONS = extension(43, b"\x02\x03\x04")
GROUPS = extension(10, b"\x00\x04\x00\x1d\x00\x17")
SIGNATURES = extension(13, b"\x00\x04\x04\x03\x08\x04")
SHARE = extension(51, struct.pack(">HHH", 36, 29, 32) + b"\x09" + b"\x00" * 31)
GOOD_HELLO = client_hello(VERSIONS, GROUPS, SIGNATURES, SHARE)

TLS_RAW = {
    "hello": record(22, GOOD_HELLO),
    "hello-then-garbage": record(22, GOOD_HELLO) + record(23, b"x" * 40),
    "hello-then-plaintext-finish": record(22, GOOD_HELLO) + record(22, b"\x14\x00\x00\x20" + b"F" * 32),
    "hello-split-records": record(22, GOOD_HELLO[:50]) + record(22, GOOD_HELLO[50:]),
    "hello-no-share": record(22, client_hello(VERSIONS, GROUPS, SIGNATURES)),
    "hello-tls12": record(22, client_hello(GROUPS, SIGNATURES, suites=b"\xc0\x2f\xc0\x2b")),
    "hello-early-data": record(22, client_hello(VERSIONS, GROUPS, SIGNATURES, SHARE, extension(42, b""))),
    "hello-long-length": record(22, b"\x01\xff\xff\xff" + GOOD_HELLO[4:]),
    "record-too-long": struct.pack(">BHH", 22, 0x0301, 0xFFFF) + b"x" * 64,
    "record-empty": record(22, b"") * 40,
    "alert": record(21, b"\x02\x28"),
    "alert-warnings": record(21, b"\x01\x00") * 8,
    "change-cipher": record(20, b"\x01") * 40,
    "plung-in-plaintext": HELLO + AUTH,
    "http": b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    "sslv2": b"\x80\x2e\x01\x00\x02\x00\x15\x00\x00\x00\x10" + b"\x07\x00\xc0" * 7 + b"C" * 16,
}

# Offset, what to do (0 = xor, 1 = drop, 2 = insert, 3 = cut), and a value.
TLS_EDITS = {
    "untouched": [],
    "first-byte": [(0, 0, 1)],
    "hello-random": [(11, 0, 0x80)],
    "hello-cut": [(100, 3, 0)],
    "flight-two": [(700, 0, 1)],
    "flight-two-dropped": [(700, 1, 0)],
    "flight-two-inserted": [(700, 2, 0x17)],
    "late": [(1150, 0, 0x40)],
    "late-cut": [(1150, 3, 0)],
}


def seeds() -> dict[tuple[str, str], bytes]:
    """The content of every file, by target and name."""
    files = {}
    for name, stream in SEEDS.items():
        # First byte: 0 = large reads, anything else = small, uneven ones.
        for suffix, cuts in (("whole", 0), ("cut", 23)):
            files["frame_parser", f"{name}-{suffix}"] = bytes([cuts]) + stream
    for name in STATEMENTS:
        files["sql_parser", name] = statement(name)
    for name, items in SEQUENCES.items():
        files["sql_parser", name] = b"\x01".join(map(statement, items))
    for name, changes in CHANGES.items():
        # First byte: whether the changes are signed.
        for suffix, resign in (("raw", 0), ("signed", 1)):
            files["policy_loader", f"{name}-{suffix}"] = bytes([resign]) + changes
    for name, changes in AUDIT_CHANGES.items():
        # First byte: whether the chain is computed again after the changes.
        for suffix, rehash in (("raw", 0), ("hashed", 1)):
            files["audit_log", f"{name}-{suffix}"] = bytes([rehash]) + changes
    # First byte: what happens, second byte: the size of the pieces.
    for name, stream in TLS_RAW.items():
        files["tls", f"{name}-whole"] = b"\x00\x00" + stream
        files["tls", f"{name}-cut"] = b"\x00\x07" + stream
    files["tls", "hello-to-client"] = b"\x02\x00" + record(22, b"\x02" + GOOD_HELLO[1:])
    for name, edits in TLS_EDITS.items():
        packed = bytes([len(edits)]) + b"".join(struct.pack(">HBB", *edit) for edit in edits)
        files["tls", f"daemon-{name}"] = b"\x01\x00" + packed + HELLO + AUTH + EXEC
        files["tls", f"client-{name}"] = b"\x03\x00" + packed + HELLO
    files["tls", "daemon-single-bytes"] = b"\x01\x01\x00" + HELLO
    files["tls", "daemon-large"] = b"\x01\x00\x00" + b"abcdefgh" * 500
    return files


def check(files: dict[tuple[str, str], bytes]) -> list[str]:
    """What is wrong with the committed files."""
    problems = []
    for (target, name), content in files.items():
        path = CORPUS / target / name
        if not path.is_file() or path.read_bytes() != content:
            problems.append(f"{target}/{name} is not what this script writes")
    for directory in sorted(CORPUS.iterdir()):
        known: dict[bytes, str] = {}
        for path in sorted(directory.iterdir()):
            content = path.read_bytes()
            if len(content) > MAX_LEN:
                problems.append(f"{directory.name}/{path.name} is longer than {MAX_LEN} bytes")
            if content in known:
                problems.append(f"{directory.name}/{path.name} is the same as {known[content]}")
            known.setdefault(content, path.name)
        if not (CORPUS.parent / f"{directory.name}.dict").is_file():
            problems.append(f"{directory.name} has no dictionary")
    return problems


def main() -> int:
    files = seeds()
    if sys.argv[1:] == ["--check"]:
        problems = check(files)
        for problem in problems:
            print(problem)
        return 1 if problems else 0
    for (target, name), content in files.items():
        (CORPUS / target).mkdir(parents=True, exist_ok=True)
        (CORPUS / target / name).write_bytes(content)
    return 0


if __name__ == "__main__":
    sys.exit(main())
