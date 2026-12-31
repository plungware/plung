"""Extract the known-answer vectors in kat_vectors.inc from their sources.

    python tests/unit/crypto/extract_vectors.py DIRECTORY

DIRECTORY holds these published files, downloaded by hand:

    gcmEncryptExtIV256.rsp, gcmDecrypt256.rsp
        from https://csrc.nist.gov/CSRC/media/Projects/
        Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip
    rfc4231.txt, rfc5869.txt, rfc8439.txt
        from https://www.rfc-editor.org/rfc/
    aes_siv_cmac_test.json
        from https://github.com/C2SP/wycheproof, directory testvectors_v1,
        commit cb2308fa39a7451e03405ef4796d62dc9924d82d (Apache-2.0)

The output is committed, so no build runs this. No vector is typed by hand.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

OUTPUT = Path(__file__).parent / "kat_vectors.inc"
# The files the committed vectors came from; the RFCs never change.
SHA256 = {
    "gcmEncryptExtIV256.rsp": "4448b4998c3f58cd9f5542ddf7c573189a721ff3d3ac24cd5177bb4910a787f8",
    "gcmDecrypt256.rsp": "ed318735a517d5a85c82d2846c23dcf56e57a352fb0f0a163d9e7617a7bd12ad",
    "aes_siv_cmac_test.json": "8619a04fbe63c0431caaade07f94c688261a0f3ee4850d761bec1200b590930c",
}


def read(directory: Path, name: str) -> str:
    data = (directory / name).read_bytes()
    if name in SHA256 and hashlib.sha256(data).hexdigest() != SHA256[name]:
        raise SystemExit(f"{name} is not the expected file")
    return data.decode("ascii", "replace").replace("\r\n", "\n")


def row(source: str, *fields: str) -> str:
    return f"    /* {source} */\n    {{" + ",\n     ".join(f'"{f}"' for f in fields) + "},\n"


def cavp(text: str, name: str, per_kind: int) -> list[str]:
    """For every combination of plaintext and AAD length (96-bit nonce,
    128-bit tag), the first valid and the first invalid vectors."""
    rows = []
    for section in re.split(r"\n(?=\[Keylen)", text)[1:]:
        params = dict(re.findall(r"\[(\w+) = (\d+)\]", section))
        if (params["IVlen"], params["Taglen"]) != ("96", "128"):
            continue
        left = {True: per_kind, False: per_kind}
        for block in section.split("Count = ")[1:]:
            fields = dict(re.findall(r"^(\w+) = ?([0-9a-f]*)$", block, re.M))
            valid = "FAIL" not in block
            if left[valid] == 0:
                continue
            left[valid] -= 1
            where = (f"{name}, PTlen {params['PTlen']}, AADlen {params['AADlen']}, "
                     f"Count {block.split()[0]}")
            rows.append(row(where + ("" if valid else ", FAIL"), fields["Key"], fields["IV"],
                            fields["AAD"], fields.get("PT", "") if valid else "invalid",
                            fields["CT"], fields["Tag"]))
    return rows


def without_page_breaks(text: str) -> str:
    return re.sub(r"\n+[^\n]+\[Page \d+\]\n\f?\n?RFC [^\n]+\n+", "\n", text)


def dump(text: str, title: str) -> str:
    """A hex dump of RFC 8439 that follows a line with its title."""
    lines = text[re.search(rf"^ *{re.escape(title)}\n", text, re.M).end():].split("\n")
    out = ""
    for line in lines:
        match = re.match(r" +\d{3}  ((?:[0-9a-f]{2} ){1,16})", line + " ")
        if not match:
            break
        out += match[1].replace(" ", "")
    return out


def rfc8439(text: str) -> list[str]:
    seal = text[text.index("\n2.8.2.  Example and Test Vector for AEAD"):]
    tag = re.search(r"Tag:\n +([0-9a-f:]{47})", seal)[1].replace(":", "")
    opened = text[text.index("\nA.5.  ChaCha20-Poly1305 AEAD Decryption"):]
    return [
        row("RFC 8439, section 2.8.2", dump(seal, "Key:"),
            dump(seal, "32-bit fixed-common part:") + dump(seal, "IV:"), dump(seal, "AAD:"),
            dump(seal, "Plaintext:"), dump(seal, "Ciphertext:"), tag),
        row("RFC 8439, appendix A.5", dump(opened, "The ChaCha20 Key"), dump(opened, "The nonce:"),
            dump(opened, "The AAD:"), dump(opened, "Plaintext::") or dump(opened, "Plaintext:"),
            dump(opened, "Ciphertext:"), dump(opened, "Received Tag:")),
    ]


def labelled(text: str, label: str) -> str:
    """Hex digits after `label`, continued on lines that hold only hex."""
    match = re.search(rf"^ *{re.escape(label)} *=? +(?:0x)?([0-9a-f]+)[^\n]*\n"
                      rf"((?: {{10,}}[0-9a-f]+(?: +\([^\n]*)?\n)*)", text, re.M)
    if not match:
        return ""
    return match[1] + "".join(re.findall(r"^ +([0-9a-f]+)", match[2], re.M))


def rfc5869(text: str) -> list[str]:
    rows = []
    for number in (1, 2, 3):
        start = text.index(f"\nA.{number}.  Test Case {number}\n")
        case = text[start:text.index(f"\nA.{number + 1}.  Test Case", start) + 1]
        assert "Hash = SHA-256" in case
        rows.append(row(f"RFC 5869, appendix A.{number}",
                        *(labelled(case, name) for name in ("IKM", "salt", "info", "OKM"))))
        assert len(labelled(case, "OKM")) == 2 * int(re.search(r"^ *L +=? *(\d+)", case, re.M)[1])
    return rows


def rfc4231(text: str) -> list[str]:
    rows = []
    for number in range(1, 8):
        start = text.index(f"\n4.{number + 1}.  Test Case {number}\n")
        case = text[start:start + 6000].split("\n4." + str(number + 2) + ".")[0] + "\n"
        rows.append(row(f"RFC 4231, section 4.{number + 1}",
                        *(labelled(case, name) for name in ("Key", "Data", "HMAC-SHA-256"))))
    return rows


def wycheproof_siv(text: str) -> list[str]:
    """All vectors with a 512-bit key. Their `ct` starts with the synthetic IV."""
    rows = []
    for group in json.loads(text)["testGroups"]:
        for test in group["tests"] if group["keySize"] == 512 else []:
            valid = test["result"] == "valid"
            rows.append(row(f"Wycheproof aes_siv_cmac_test.json, tcId {test['tcId']}, "
                            f"{test['comment']}", test["key"], test["aad"],
                            test["msg"] if valid else "invalid", test["ct"][32:], test["ct"][:32]))
    return rows


def main() -> None:
    source = Path(sys.argv[1])
    rfc = {n: without_page_breaks(read(source, f"rfc{n}.txt")) for n in (4231, 5869, 8439)}
    parts = [
        ("aes_gcm_seal", "aead_vector_t",
         cavp(read(source, "gcmEncryptExtIV256.rsp"), "NIST CAVP gcmEncryptExtIV256.rsp", 2)),
        ("aes_gcm_open", "aead_vector_t",
         cavp(read(source, "gcmDecrypt256.rsp"), "NIST CAVP gcmDecrypt256.rsp", 1)),
        ("chacha20_poly1305", "aead_vector_t", rfc8439(rfc[8439])),
        ("aes_256_siv", "siv_vector_t", wycheproof_siv(read(source, "aes_siv_cmac_test.json"))),
        ("hkdf_sha256", "hkdf_vector_t", rfc5869(rfc[5869])),
        ("hmac_sha256", "hmac_vector_t", rfc4231(rfc[4231])),
    ]
    text = "/* Generated by extract_vectors.py from the published files it names. */\n"
    for name, kind, rows in parts:
        text += f"\nstatic const {kind} {name}[] = {{\n" + "".join(rows) + "};\n"
        print(name, len(rows))
    OUTPUT.write_text(text, encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
