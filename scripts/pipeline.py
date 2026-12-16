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
FAILED_ENVELOPE = "020e8185ba8213eff13ec7377128e9e02e9add396a20f1bf1016dd6def8b9016"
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
    require(len(raw) == 256 and expected_digest != FAILED_ENVELOPE)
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


def provider_id():
    value = os.environ["ATTESTATION_ID"]
    require(re.fullmatch("[1-9][0-9]{0,19}", value))
    return value


def write_bundle_summary(stream, encoded, sha):
    stream.write("Original bundle SHA-256: `" + sha + "`\n\n")
    stream.write("Original bundle bytes (base64)\n\n```text\n" + encoded + "\n```\n")


def load_verifier():
    revision = os.environ["GITHUB_SHA"]
    require(re.fullmatch("[0-9a-f]{40}", revision))
    url = "https://raw.githubusercontent.com/" + REPO + "/" + revision + "/scripts/verify_bundle.py"
    with urllib.request.build_opener(NoRedirect()).open(url, timeout=15) as response:
        require(response.status == 200 and response.url == url)
        code = response.read(32769)
    require(len(code) <= 32768 and digest(code) == "170fcd5e265cff264d3078fd7eae962fd403cebac5e0fa08de97d4cc1b01f6f2")
    with tempfile.TemporaryDirectory() as directory:
        module = Path(directory) / "verify_bundle.py"
        module.write_bytes(code)
        return runpy.run_path(str(module))


def fields(record, *names):
    require(type(record) is dict and set(record) == set(names))


def single(records):
    require(type(records) is list and len(records) == 1)
    return records[0]


def public_export(bundle_bytes, subject_digest, verifier):
    # Allow only the pinned action's public-good DSSE/Rekor v1 transport. Apply
    # the same strict parser and native predicate policy as independent verification.
    parse = verifier["parse_json"]
    decode = verifier["decode"]
    obj = parse(bundle_bytes)
    fields(obj, "mediaType", "verificationMaterial", "dsseEnvelope")
    require(obj["mediaType"] in {"application/vnd.dev.sigstore.bundle.v0.3+json",
                                 "application/vnd.dev.sigstore.bundle+json;version=0.3"})
    dsse = obj["dsseEnvelope"]
    fields(dsse, "payloadType", "payload", "signatures")
    sig = single(dsse["signatures"])
    fields(sig, "sig")
    decode(sig["sig"], 1024)
    require(dsse["payloadType"] == "application/vnd.in-toto+json")
    payload = decode(dsse["payload"], 8192)
    require(parse(payload) == verifier["native_statement"](subject_digest, os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_ID"]))
    material = obj["verificationMaterial"].copy()
    require(material.pop("timestampVerificationData", {}) == {})
    fields(material, "certificate", "tlogEntries")
    fields(material["certificate"], "rawBytes")
    cert = decode(material["certificate"]["rawBytes"], 8192)
    entry = single(material["tlogEntries"])
    fields(entry, "logIndex", "logId", "kindVersion", "integratedTime", "inclusionPromise", "inclusionProof", "canonicalizedBody")
    require(entry["kindVersion"] == {"kind":"dsse", "version":"0.0.1"})
    fields(entry["logId"], "keyId")
    require(len(decode(entry["logId"]["keyId"], 32)) == 32)
    fields(entry["inclusionPromise"], "signedEntryTimestamp")
    decode(entry["inclusionPromise"]["signedEntryTimestamp"], 1024)
    proof = entry["inclusionProof"]
    fields(proof, "logIndex", "rootHash", "treeSize", "hashes", "checkpoint")
    for value in (entry["logIndex"], entry["integratedTime"], proof["logIndex"], proof["treeSize"]):
        require(re.fullmatch(r"0|[1-9][0-9]{0,19}", value))
    require(type(proof["hashes"]) is list and len(proof["hashes"]) <= 64)
    for value in [proof["rootHash"], *proof["hashes"]]:
        require(len(decode(value, 32)) == 32)
    fields(proof["checkpoint"], "envelope")
    note = re.fullmatch(r"rekor\.sigstore\.dev - [0-9]{1,20}\n([0-9]{1,20})\n([A-Za-z0-9+/=]+)\n\n"
                        r"\u2014 rekor\.sigstore\.dev ([A-Za-z0-9+/=]+)\n", proof["checkpoint"]["envelope"])
    require(note and note[1] == proof["treeSize"] and note[2] == proof["rootHash"])
    decode(note[3], 1024)
    body = parse(decode(entry["canonicalizedBody"], 16384))
    fields(body, "apiVersion", "kind", "spec")
    require(body["apiVersion"] == "0.0.1" and body["kind"] == "dsse")
    spec = body["spec"]
    fields(spec, "envelopeHash", "payloadHash", "signatures")
    require(spec["payloadHash"] == {"algorithm":"sha256", "value":digest(payload)})
    fields(spec["envelopeHash"], "algorithm", "value")
    require(spec["envelopeHash"]["algorithm"] == "sha256" and re.fullmatch("[0-9a-f]{64}", spec["envelopeHash"]["value"]))
    logged = single(spec["signatures"])
    fields(logged, "signature", "verifier")
    require(logged["signature"] == sig["sig"])
    pem = decode(logged["verifier"], 12288).decode("ascii")
    encoded_cert = re.fullmatch(r"-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+)-----END CERTIFICATE-----\n?", pem)
    require(encoded_cert and decode(encoded_cert[1].replace("\n",""), 8192) == cert)


def retain_bundle(subject_digest):
    # This path and the ID are outputs of the pinned action after GitHub persistence.
    attestation = provider_id()
    with open(os.environ["PUBLIC_BUNDLE_PATH"], "rb") as source:
        bundle = source.read(65537)
    require(0 < len(bundle) <= 65536)
    public_export(bundle, subject_digest, load_verifier())
    encoded = base64.b64encode(bundle).decode("ascii")
    bundle_digest = digest(bundle)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="ascii", newline="\n") as summary:
        summary.write("GitHub attestation ID: `" + attestation + "`\n\n")
        write_bundle_summary(summary, encoded, bundle_digest)
    output("bundle", encoded)
    output("bundle-digest", bundle_digest)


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
    elif stage == "retain-bundle":
        require(os.environ["VALIDATED_DIGEST"] == digest(raw))
        retain_bundle(digest(raw))
    elif stage == "distribute":
        require(os.environ["SIGNED_DIGEST"] == digest(raw))
        attestation = provider_id()
        encoded = os.environ["PUBLIC_BUNDLE"]
        require(0 < len(encoded) <= 87384)
        bundle = base64.b64decode(encoded, validate=True)
        require(0 < len(bundle) <= 65536 and base64.b64encode(bundle).decode("ascii") == encoded)
        bundle_digest = digest(bundle)
        require(bundle_digest == os.environ["ORIGINAL_BUNDLE_DIGEST"])
        approved_fixture()
        verifier = load_verifier()
        public_export(bundle, digest(raw), verifier)
        verifier["verify_genesis"](raw, encoded)
        # Recheck on the real clock after all bounded network reads and crypto.
        unpack(os.environ["CANDIDATE"], digest(raw), dt.datetime.now(UTC))
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8", newline="\n") as out:
            out.write("Synthetic release envelope (UTF-8, LF)\n\n```json\n")
            out.write(raw.decode("ascii"))
            out.write("```\n\nEnvelope SHA-256: `" + digest(raw) + "`\n")
            out.write("GitHub attestation ID: `" + attestation + "`\n")
            write_bundle_summary(out, encoded, bundle_digest)
    else:
        raise ValueError("Unsupported stage")


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2 and sys.argv[1] in {"generate", "validate", "sign-check", "retain-bundle", "distribute"})
        require(os.environ.get("SYNTHETIC_DEBUG") != "1" and os.environ.get("RUNNER_DEBUG") != "1")
        run(sys.argv[1])
    except Exception:
        sys.exit("Synthetic stage rejected.")
