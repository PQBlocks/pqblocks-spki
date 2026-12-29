"""Optional external oracle. Run from the crate root with Python 3 and OpenSSL 3.5+."""
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import base64
import re
import sys

FIXTURES = Path("tests/fixtures")
NAMES = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
NAMES += [f"SLH-DSA-{digest}-{size}{flavor}" for digest in ("SHA2", "SHAKE")
          for size in (128, 192, 256) for flavor in ("s", "f")]


def command(*args, data=b""):
    return run(args, input=data, check=True, capture_output=True).stdout


def fresh(name):
    # The disposable key stays in process memory and the stdin pipe.
    return command("openssl", "pkey", "-pubout", "-outform", "DER",
                   data=command("openssl", "genpkey", "-algorithm", name))


def check(name, source, data):
    public = command("openssl", "pkey", "-inform", "DER", "-pubin", "-pubout", "-outform", "DER", data=data)
    assert data == public
    dump = command("openssl", "asn1parse", "-inform", "DER", data=data).decode()
    assert name.lower() in dump.lower(), dump
    offset, header, size = map(int, re.search(r"(\d+):d=1\s+hl=(\d+)\s+l=\s*(\d+) prim:\s*BIT STRING", dump).groups())
    key = data[offset+header+1:]
    assert len(key) == size - 1
    role = "Encapsulate" if name.startswith("ML-KEM") else "VerifySignature"
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "public.der"
        path.write_bytes(data)
        result = command("target/debug/examples/inspect", path).decode().splitlines()
    assert result == [f"{name} {role} {len(key)}", key.hex()], result[0]
    print(source, result[0], "OK")


if __name__ == "__main__":
    if sys.argv[1:] == ["--generate"]:
        for name in NAMES:
            (FIXTURES / (name + ".der")).write_bytes(fresh(name))
        sys.exit()
    for name in NAMES:
        check(name, "stored", (FIXTURES / (name + ".der")).read_bytes())
        check(name, "fresh", fresh(name))
    if len(sys.argv) == 2:
        for rfc, names in [(9881, NAMES[:3]), (9909, NAMES[6:7]), (9935, NAMES[3:6])]:
            text = (Path(sys.argv[1]) / f"{rfc}.txt").read_text()
            blocks = re.findall(r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", text, re.S)
            assert len(blocks) == len(names)
            for name, block in zip(names, blocks):
                check(name, f"RFC{rfc}", base64.b64decode(block))

    # Ensure an issuer signature cannot be confused with the subject key.
    with TemporaryDirectory() as tmp:
        public_file = Path(tmp) / "subject.pem"
        subject = (FIXTURES / "ML-KEM-768.der").read_bytes()
        public_file.write_bytes(command("openssl", "pkey", "-pubin", "-inform", "DER", "-pubout", data=subject))
        cert = command("openssl", "x509", "-new", "-subj", "/CN=Test", "-force_pubkey", public_file,
                       "-key", "/dev/stdin", data=command("openssl", "genpkey", "-algorithm", "ED25519"))
        text = command("openssl", "x509", "-text", "-noout", data=cert)
        assert b"Signature Algorithm: ED25519" in text
        extracted = command("openssl", "x509", "-pubkey", "-noout", data=cert)
        der = command("openssl", "pkey", "-pubin", "-pubout", "-outform", "DER", data=extracted)
        assert subject == der
        check("ML-KEM-768", "ED25519-signed-certificate", der)
