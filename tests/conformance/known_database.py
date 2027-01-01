"""A database with known keys, for vectors that contain ciphertext.

`plung --init` creates the database. This module then writes the keyring and the
policy into it, as include/plung/plung_keyring.h and src/policy/policy_store.c
describe them. It shares no code with plung: the ciphers are those of
tests/unit/crypto/make_golden_vectors.py, which checks them against published
vectors. So a daemon that accepts the database also reads these formats as they
are documented.

The keys are hashes of fixed texts and protect nothing.
"""

import sqlite3
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "unit/crypto"))

import make_golden_vectors as crypto

SCHEMA_VERSION = 1
POLICY_VERSION = 2
RANDOM, DETERMINISTIC = 1, 2  # modes of a rule

MASTER_KEY = crypto.secret("conformance master key")
TOKEN = crypto.secret("conformance token")
DEKS = {
    number: crypto.secret(f"conformance dek {number}") for number in (1, 2, 0x0102030405060708)
}
ALGORITHMS = {1: crypto.AES_GCM, 2: crypto.CHACHA, 0x0102030405060708: crypto.AES_SIV}

TABLES = [
    "CREATE TABLE v(id INTEGER PRIMARY KEY, d, d2, r, c, p)",
    "CREATE TABLE w(id INTEGER PRIMARY KEY, d UNIQUE, r)",
]
# Table, column, mode and key, in the order in which the seal covers them.
RULES = [
    ("v", "c", RANDOM, 2),
    ("v", "d", DETERMINISTIC, 0x0102030405060708),
    ("v", "d2", DETERMINISTIC, 0x0102030405060708),
    ("v", "r", RANDOM, 1),
    ("w", "d", DETERMINISTIC, 0x0102030405060708),
    ("w", "r", RANDOM, 1),
]
#: The same without a deterministic column, so that this mode stays off.
RULES_WITHOUT_DET = [rule for rule in RULES if rule[2] != DETERMINISTIC]


def deterministic(column, encoded):
    """The blob for an encoded value in a column such as "v.d"."""
    key = 0x0102030405060708
    return crypto.det_blob(DEKS[key], key, column.encode(), encoded)


def _name(text):
    return struct.pack(">H", len(text)) + text.encode()


def write(path, rules=RULES):
    """Give a new database its tables, keys and rules."""
    auth_key = crypto.hkdf(MASTER_KEY, b"plung.policy-auth")
    ring = crypto.keyring_export(
        crypto.hkdf(MASTER_KEY, b"plung.kek"),
        1,
        len(DEKS),
        [(number, 1, ALGORITHMS[number], 0, dek) for number, dek in DEKS.items()],
    )
    signatures = [
        crypto.hmac_sha256(
            auth_key,
            b"plung.policy.row.v1\0"
            + struct.pack(">BBBQ", 1, mode, ALGORITHMS[key], key)
            + _name(table)
            + _name(column),
        )
        for table, column, mode, key in rules
    ]
    seal = crypto.hmac_sha256(
        auth_key,
        b"plung.policy.set.v1\0"
        + struct.pack(">IQ", SCHEMA_VERSION, POLICY_VERSION)
        + crypto.hmac_sha256(auth_key, b"plung.policy.key.v1\0" + ring)
        + struct.pack(">I", len(rules))
        + b"".join(signatures),
    )
    db = sqlite3.connect(path)
    for statement in TABLES:
        db.execute(statement)
    stored = db.execute("SELECT value FROM plunged_meta WHERE name = 'schema_version'")
    assert stored.fetchone() == (SCHEMA_VERSION,)
    db.execute("DELETE FROM plunged_keyring")
    db.execute("INSERT INTO plunged_keyring(kind, data) VALUES (1, ?)", (ring,))
    db.executemany(
        "INSERT INTO plunged_policy VALUES (1, ?, ?, ?, ?, ?, ?)",
        [
            (table, column, mode, ALGORITHMS[key], key, signature)
            for (table, column, mode, key), signature in zip(rules, signatures, strict=True)
        ],
    )
    for name, value in (("policy_version", POLICY_VERSION), ("policy_seal", seal)):
        db.execute("UPDATE plunged_meta SET value = ? WHERE name = ?", (value, name))
    db.commit()
    db.close()
