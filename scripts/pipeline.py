"""Synthetic genesis attestation stages. All candidate bytes are public."""
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import sys
import tempfile
import urllib.request

CHANNEL = "sunday-signal.synthetic.keyless.v1"
REPO = "shadowsfyre1-spec/sunday-signal-keyless-lab"
TARGET = "64c84d6f8cc312e4ef475007195301a0901f8bd6579583d7948cbb79b5687f8f"
UTC = dt.timezone.utc


def require(value):
    if not value:
        raise ValueError("Stage rejected")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def stamp(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def envelope(issued):
    return {"channel": CHANNEL, "sequence": 1, "operation": "publish",
            "parent": None, "target": TARGET, "issued_at": stamp(issued),
            "expires_at": stamp(issued + dt.timedelta(minutes=30)), "schema": 1}


def output(name, value):
    # Only internal field names and validated single-line values enter the runner protocol.
    require("\n" not in value and "\r" not in value)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8", newline="\n") as stream:
        stream.write(name + "=" + value + "\n")


def unpack(encoded, expected_digest, now):
    require(len(encoded) <= 1024 and re.fullmatch("[0-9a-f]{64}", expected_digest))
    raw = base64.b64decode(encoded, validate=True)
    require(base64.b64encode(raw).decode("ascii") == encoded and digest(raw) == expected_digest)
    obj = json.loads(raw)
    issued = dt.datetime.strptime(obj["issued_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    require(issued <= now < issued + dt.timedelta(minutes=30))
    # Byte comparison rejects extra or duplicate fields, alternate encodings and non-genesis releases.
    require(raw == canonical(envelope(issued)))
    return raw


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def approved_fixture():
    revision = os.environ["GITHUB_SHA"]
    require(re.fullmatch("[0-9a-f]{40}", revision))
    url = "https://raw.githubusercontent.com/" + REPO + "/" + revision + "/fixtures/alpha.json"
    with urllib.request.build_opener(NoRedirect()).open(url, timeout=15) as response:
        require(response.status == 200 and response.url == url)
        raw = response.read(49)
    require(len(raw) == 48 and digest(raw) == TARGET)


def run(stage):
    now = dt.datetime.now(UTC).replace(microsecond=0)
    if stage == "generate":
        raw = canonical(envelope(now))
        output("envelope", base64.b64encode(raw).decode("ascii"))
        output("digest", digest(raw))
        return
    raw = unpack(os.environ["CANDIDATE"], os.environ["SUBJECT_DIGEST"], now)
    if stage == "validate":
        approved_fixture()
        output("digest", digest(raw))
    elif stage == "sign-check":
        # The signer independently reconstructs the exact approved body and checks the validator's digest.
        require(os.environ["VALIDATED_DIGEST"] == digest(raw))
        require(os.environ.get("RUNNER_DEBUG") != "1")
        output("digest", digest(raw))
    elif stage == "distribute":
        require(os.environ["SIGNED_DIGEST"] == digest(raw))
        revision = os.environ["GITHUB_SHA"]
        require(re.fullmatch("[0-9a-f]{40}", revision))
        url = "https://raw.githubusercontent.com/" + REPO + "/" + revision + "/scripts/verify_bundle.py"
        with urllib.request.build_opener(NoRedirect()).open(url, timeout=15) as response:
            require(response.status == 200 and response.url == url)
            verifier = response.read(16385)
        require(len(verifier) <= 16384 and digest(verifier) == "8e23141b601ccf16558df450713a0e5241fa358493bfb640c1874eb9e2cc5f1a")
        with tempfile.TemporaryDirectory() as tmp:
            module = Path(tmp) / "verify_bundle.py"
            module.write_bytes(verifier)
            runpy.run_path(str(module))["verify_genesis"](raw, os.environ["PUBLIC_BUNDLE"])
        attestation = os.environ["ATTESTATION_ID"]
        require(re.fullmatch("[1-9][0-9]{0,19}", attestation))
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8", newline="\n") as out:
            out.write("Synthetic release envelope (UTF-8, LF)\n\n```json\n")
            out.write(raw.decode("ascii"))
            out.write("```\n\nEnvelope SHA-256: `" + digest(raw) + "`\n")
            out.write("GitHub attestation ID: `" + attestation + "`\n")
    else:
        raise ValueError("Unsupported stage")


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2 and sys.argv[1] in {"generate", "validate", "sign-check", "distribute"})
        run(sys.argv[1])
    except Exception:
        sys.exit("Synthetic stage rejected.")
