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


def inspect_proof(bundle):
    require(bundle["mediaType"] == "application/vnd.dev.sigstore.bundle.v0.3+json" or
            bundle["mediaType"] == "application/vnd.dev.sigstore.bundle+json;version=0.3")
    entries = bundle["verificationMaterial"]["tlogEntries"]
    require(len(entries) == 1)
    proof = entries[0]["inclusionProof"]
    require(bool(proof["checkpoint"]["envelope"]) and bool(proof["rootHash"]))
    require(0 <= int(proof["logIndex"]) < int(proof["treeSize"]))


def verify_bundle(exe, work, root_path, release, bundle, repo, repo_id, owner_id, rev, signer_uri, signer_rev, caller):
    inspect_proof(json.loads(bundle))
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
    proc = subprocess.run([str(exe), "attestation", "verify", str(dest), "-R", repo,
                           "--bundle", str(b), "--custom-trusted-root", str(root_path),
                           "--cert-identity", signer_uri, "--cert-oidc-issuer", ISSUER,
                           "--source-ref", "refs/heads/main", "--source-digest", rev,
                           "--signer-digest", signer_rev, "--deny-self-hosted-runners",
                           "--predicate-type", PREDICATE_TYPE, "--format", "json"],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
    require(proc.returncode == 0 and len(proc.stdout) < 524288)
    rows = json.loads(proc.stdout)
    require(len(rows) == 1)
    verified = rows[0]["verificationResult"]
    cert = verified["signature"]["certificate"]
    required = {"issuer": ISSUER, "buildTrigger": "workflow_dispatch", "runnerEnvironment": "github-hosted",
                "buildSignerURI": signer_uri, "buildSignerDigest": signer_rev,
                "sourceRepositoryIdentifier": repo_id, "sourceRepositoryOwnerIdentifier": owner_id,
                "sourceRepositoryURI": "https://github.com/" + repo, "sourceRepositoryDigest": rev,
                "sourceRepositoryRef": "refs/heads/main", "buildConfigDigest": rev,
                "buildConfigURI": "https://github.com/" + repo + "/" + caller + "@refs/heads/main"}
    require(all(cert.get(k) == v for k, v in required.items()))
    statement = verified["statement"]
    require(statement["predicateType"] == PREDICATE_TYPE and len(statement["subject"]) == 1)
    require(statement["subject"][0]["digest"] == {"sha256": digest})
    times = [dt.datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00"))
             for item in verified["verifiedTimestamps"] if item["type"] in {"Tlog", "TimestampAuthority"}]
    require(bool(times) and all(t.tzinfo is not None for t in times))
    return min(times)


def verify_genesis(release, encoded_bundle):
    require(len(encoded_bundle) <= 88000)
    bundle = base64.b64decode(encoded_bundle, validate=True)
    require(len(bundle) <= 65536)
    rev = os.environ["GITHUB_SHA"]
    repo_id = os.environ["GITHUB_REPOSITORY_ID"]
    require(re.fullmatch("[0-9a-f]{40}", rev) and re.fullmatch("[1-9][0-9]*", repo_id))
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
        signer = "https://github.com/" + REPO + "/.github/workflows/sign.yml@refs/heads/main"
        signed = verify_bundle(exe, work, root, release, bundle, REPO, repo_id, "271632080",
                               rev, signer, rev, ".github/workflows/rehearse.yml")
        event = json.loads(release)
        issue = dt.datetime.fromisoformat(event["issued_at"].replace("Z", "+00:00"))
        expiry = dt.datetime.fromisoformat(event["expires_at"].replace("Z", "+00:00"))
        require(issue <= signed < expiry and dt.datetime.now(dt.timezone.utc) < expiry)
