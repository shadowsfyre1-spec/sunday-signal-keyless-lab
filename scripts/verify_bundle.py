"""Verify a public Sigstore bundle and certificate claims before reporting distribution."""
import base64
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

REPO = "shadowsfyre1-spec/sunday-signal-keyless-lab"
ROOT_SHA = "3c2cc7f357dc064ec527fdcd78da6e9245c21a381e1abaa0f2b62b186bcac1a1"
GH_ARCHIVE_SHA = "79e7ab5db738c48777b696e374f8b428f0647debfb424f44d2f426370407fe2f"
ISSUER = "https://token.actions.githubusercontent.com"
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"


def require(ok):
    if not ok:
        raise ValueError("Verification rejected")


class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        if (req.full_url != "https://github.com/cli/cli/releases/download/v2.105.0/gh_2.105.0_linux_amd64.tar.gz"
                or target.scheme != "https" or target.netloc not in {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, size, expected_sha):
    with urllib.request.build_opener(ReleaseRedirect()).open(url, timeout=25) as response:
        require(response.status == 200)
        data = response.read(size + 1)
    require(len(data) <= size and hashlib.sha256(data).hexdigest() == expected_sha)
    return data


REPO_ID = "1496972174"
OWNER_ID = "271632080"
OWNER = "shadowsfyre1-spec"
ORIGIN = "https://github.com/" + REPO
API = "https://api.github.com/repos/" + REPO
CALLER = ".github/workflows/rehearse.yml"
SIGNER = ORIGIN + "/.github/workflows/sign.yml@refs/heads/main"
REF = "refs/heads/main"
BUILD_TYPE = "https://actions.github.io/buildtypes/workflow/v1"
SUBJECT = "synthetic-genesis-envelope.json"


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=unique_fields, parse_constant=lambda _: require(False))


def decode(text, maximum):
    require(type(text) is str and 0 < len(text) <= 4 * ((maximum + 2) // 3))
    raw = base64.b64decode(text, validate=True)
    require(len(raw) <= maximum and base64.b64encode(raw).decode("ascii") == text)
    return raw


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def api_json(path, maximum):
    url = API + path
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                                   "X-GitHub-Api-Version": "2022-11-28"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=10) as response:
        require(response.status == 200 and response.url == url)
        body = response.read(maximum + 1)
    require(len(body) <= maximum)
    return parse_json(body)


def decode_snappy(block):
    # GitHub CLI v2.105.0 reads a raw Snappy block from deferred bundle storage.
    # The prefix declares decompressed bytes; enforce both bounds before expanding.
    require(0 < len(block) <= 81920)
    cursor = 0

    def take(count):
        nonlocal cursor
        require(0 < count <= len(block) - cursor)
        start = cursor
        cursor += count
        return block[start:cursor]

    size = 0
    for shift in (0, 7, 14):
        byte = take(1)[0]
        size |= (byte & 127) << shift
        if byte < 128:
            break
    else:
        raise ValueError("Verification rejected")
    require(0 < size <= 65536)
    output = bytearray()
    while cursor < len(block):
        tag = take(1)[0]
        kind, prefix = tag & 3, tag >> 2
        if kind == 0:
            count = 1 + (prefix if prefix < 60 else int.from_bytes(take(prefix - 59), "little"))
            require(count <= size - len(output))
            output.extend(take(count))
        else:
            if kind == 1:
                count = 4 + (prefix & 7)
                offset = ((tag & 0xE0) << 3) | take(1)[0]
            else:
                count = 1 + prefix
                offset = int.from_bytes(take(2 if kind == 2 else 4), "little")
            require(0 < offset <= len(output) and count <= size - len(output))
            start = len(output) - offset
            pattern = output[start:start + min(count, offset)]
            output.extend((pattern * ((count + len(pattern) - 1) // len(pattern)))[:count])
    require(len(output) == size)
    return bytes(output)


def fetch_stored_bundle(locator, expected_repository_id):
    # Accept locators only from a matching GitHub API response. Never log or persist the signed query.
    try:
        require(type(locator) is str and len(locator) <= 4096 and locator.isascii() and
                all(32 < ord(c) < 127 for c in locator))
        parts = urllib.parse.urlsplit(locator)
        require(parts.scheme == "https" and parts.netloc == "tmaproduction.blob.core.windows.net" and
                parts.query and not parts.fragment and re.fullmatch(
                    r"/attestations/([0-9]+)/[0-9]{4}/[0-9]{2}/[0-9]{2}/[0-9]+\.json\.sn", parts.path) and
                parts.path.split("/")[2] == expected_repository_id)
        req = urllib.request.Request(locator, headers={"Accept-Encoding": "identity"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(req, timeout=10) as res:
            require(res.status == 200 and res.url == locator and res.headers.get("Content-Encoding", "identity") == "identity")
            block = res.read(81921)
        return parse_json(decode_snappy(block))
    except Exception:
        # Even HTTPError's string contains the complete temporary URL.
        raise ValueError("Verification rejected") from None


def match_registry(result, original):
    rows = result["attestations"]
    require(isinstance(rows, list) and len(rows) == 1)
    row = rows[0]
    require(type(row["repository_id"]) is int and str(row["repository_id"]) == REPO_ID)
    if "id" in row:
        require(str(row["id"]) == os.environ["ATTESTATION_ID"])
    stored = row.get("bundle")
    if stored is None:
        stored = fetch_stored_bundle(row.get("bundle_url"), REPO_ID)
    require(isinstance(stored, dict))
    # Sorting tolerates registry reformatting while retaining every field and scalar type.
    require(json.dumps(stored, sort_keys=True, allow_nan=False) ==
            json.dumps(original, sort_keys=True, allow_nan=False))


def confirm_persistence(digest, original, expiry):
    # Prefer inline responses; deferred locators are resolved only for the exact matched record.
    path = "/attestations/sha256:" + digest + "?per_page=2"
    for delay in (0, 2, 4, 8):
        require(dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=delay) < expiry)
        if delay:
            time.sleep(delay)
        try:
            result = api_json(path, 262144)
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            continue
        if result.get("attestations") == []:
            continue
        match_registry(result, original)
        return
    raise ValueError("Verification rejected")


def confirm_run(run, rev, run_id):
    require(str(run["id"]) == run_id and run["run_number"] == 2 and run["run_attempt"] == 1)
    require(run_id != "49420608290" and run["workflow_id"] == 454349761)
    require(run["event"] == "workflow_dispatch" and run["head_branch"] == "main" and
            run["head_sha"] == rev and run["path"] == CALLER and run["status"] == "in_progress")
    for key in ("actor", "triggering_actor"):
        require(str(run[key]["id"]) == OWNER_ID and run[key]["login"] == OWNER)
    for key in ("repository", "head_repository"):
        repo = run[key]
        require(str(repo["id"]) == REPO_ID and repo["full_name"] == REPO and repo["private"] is False and
                str(repo["owner"]["id"]) == OWNER_ID)


def native_statement(digest, rev, run_id):
    invocation = ORIGIN + "/actions/runs/" + run_id + "/attempts/1"
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": SUBJECT, "digest": {"sha256": digest}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "externalParameters": {"workflow": {"ref": REF, "repository": ORIGIN, "path": CALLER}},
                "internalParameters": {"github": {"event_name": "workflow_dispatch", "repository_id": REPO_ID,
                                                  "repository_owner_id": OWNER_ID, "runner_environment": "github-hosted"}},
                "resolvedDependencies": [{"uri": "git+" + ORIGIN + "@" + REF, "digest": {"gitCommit": rev}}],
            },
            "runDetails": {"builder": {"id": SIGNER}, "metadata": {"invocationId": invocation}},
        },
    }


def verify_bundle(exe, work, root_path, release, bundle, rev, run_id):
    obj = parse_json(bundle)
    require(obj["mediaType"] in {"application/vnd.dev.sigstore.bundle.v0.3+json",
                                "application/vnd.dev.sigstore.bundle+json;version=0.3"})
    entries = obj["verificationMaterial"]["tlogEntries"]
    require(len(entries) == 1)
    proof = entries[0]["inclusionProof"]
    require(bool(proof["checkpoint"]["envelope"]) and bool(proof["rootHash"]))
    require(0 <= int(proof["logIndex"]) < int(proof["treeSize"]))
    dsse = obj["dsseEnvelope"]
    require(dsse["payloadType"] == "application/vnd.in-toto+json" and len(dsse["signatures"]) == 1)
    digest = hashlib.sha256(release).hexdigest()
    dest = work / "envelope.json"
    dest.write_bytes(release)
    b = work / "bundle.json"
    b.write_bytes(bundle)
    # Inputs are local and the cryptographic verifier has no GitHub token or proxy route.
    env = {"HOME": str(work), "GH_CONFIG_DIR": str(work), "NO_COLOR": "1", "GH_PROMPT_DISABLED": "1",
           "HTTPS_PROXY": "http://127.0.0.1:1", "HTTP_PROXY": "http://127.0.0.1:1", "NO_PROXY": ""}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    proc = subprocess.run([str(exe), "attestation", "verify", str(dest), "-R", REPO,
                           "--bundle", str(b), "--custom-trusted-root", str(root_path),
                           "--cert-identity", SIGNER, "--cert-oidc-issuer", ISSUER,
                           "--source-ref", "refs/heads/main", "--source-digest", rev,
                           "--signer-digest", rev, "--deny-self-hosted-runners",
                           "--predicate-type", PREDICATE_TYPE, "--format", "json"],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
    require(proc.returncode == 0 and len(proc.stdout) < 524288)
    rows = parse_json(proc.stdout)
    require(len(rows) == 1)
    verified = rows[0]["verificationResult"]
    cert = verified["signature"]["certificate"]
    invocation = ORIGIN + "/actions/runs/" + run_id + "/attempts/1"
    required = {
        "issuer": ISSUER, "buildTrigger": "workflow_dispatch", "runnerEnvironment": "github-hosted",
        "buildSignerURI": SIGNER, "subjectAlternativeName": SIGNER, "buildSignerDigest": rev,
        "sourceRepositoryIdentifier": REPO_ID, "sourceRepositoryOwnerIdentifier": OWNER_ID,
        "sourceRepositoryOwnerURI": "https://github.com/" + OWNER, "sourceRepositoryURI": ORIGIN,
        "sourceRepositoryDigest": rev, "sourceRepositoryRef": REF, "buildConfigDigest": rev,
        "buildConfigURI": ORIGIN + "/" + CALLER + "@" + REF, "runInvocationURI": invocation,
        "sourceRepositoryVisibilityAtSigning": "public",
    }
    require(all(cert.get(k) == v for k, v in required.items()))
    expected = native_statement(digest, rev, run_id)
    require(verified["statement"] == expected and parse_json(decode(dsse["payload"], 8192)) == expected)
    times = [timestamp(item["timestamp"]) for item in verified["verifiedTimestamps"]
             if item["type"] in {"Tlog", "TimestampAuthority"}]
    require(bool(times))
    return times


def timestamp(value):
    parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.tzinfo is not None)
    return parsed


def verify_genesis(release, encoded_bundle):
    bundle = decode(encoded_bundle, 65536)
    require(hashlib.sha256(bundle).hexdigest() == os.environ["ORIGINAL_BUNDLE_DIGEST"])
    rev = os.environ["GITHUB_SHA"]
    run_id = os.environ["GITHUB_RUN_ID"]
    require(re.fullmatch("[0-9a-f]{40}", rev) and rev == os.environ["SYNTHETIC_APPROVED_SHA"])
    require(os.environ["GITHUB_REPOSITORY_ID"] == REPO_ID and re.fullmatch("[1-9][0-9]{0,19}", run_id))
    run = api_json("/actions/runs/" + run_id + "/attempts/1", 131072)
    confirm_run(run, rev, run_id)
    obj = parse_json(release)
    issue = timestamp(obj["issued_at"])
    expiry = timestamp(obj["expires_at"])
    require(timestamp(run["run_started_at"]) <= issue and expiry == issue + dt.timedelta(minutes=30))
    digest = hashlib.sha256(release).hexdigest()
    confirm_persistence(digest, parse_json(bundle), expiry)
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        gh_asset = download("https://github.com/cli/cli/releases/download/v2.105.0/gh_2.105.0_linux_amd64.tar.gz",
                            15050573, GH_ARCHIVE_SHA)
        with tarfile.open(fileobj=io.BytesIO(gh_asset), mode="r:gz") as tgz:
            member = tgz.getmember("gh_2.105.0_linux_amd64/bin/gh")
            require(member.isfile() and member.size < 100000000)
            exe = work / "gh"
            exe.write_bytes(tgz.extractfile(member).read())
            exe.chmod(0o500)
        root = work / "root.jsonl"
        root.write_bytes(download("https://raw.githubusercontent.com/" + REPO + "/" + rev + "/trust/public-good.jsonl",
                                  16384, ROOT_SHA))
        signed_times = verify_bundle(exe, work, root, release, bundle, rev, run_id)
        observed = dt.datetime.now(dt.timezone.utc)
        require(all(issue <= t <= observed < expiry for t in signed_times))
