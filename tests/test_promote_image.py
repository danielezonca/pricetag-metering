import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "promote_image.py"
REPOSITORY = "redhat-et/pricetag-metering"
SOURCE_TAG = "sha-" + "a" * 40
MANIFEST = (
    '{"schemaVersion":2,'
    '"mediaType":"application/vnd.docker.distribution.manifest.v2+json",'
    '"config":{"mediaType":"application/vnd.docker.container.image.v1+json",'
    '"size":2,"digest":"sha256:' + "b" * 64 + '"},'
    '"layers":[]}\n'
).encode()
DIGEST = "sha256:" + hashlib.sha256(MANIFEST).hexdigest()
OTHER_MANIFEST = MANIFEST.replace(b'"layers":[]', b'"layers":[{"size":0}]')
OTHER_DIGEST = "sha256:" + hashlib.sha256(OTHER_MANIFEST).hexdigest()


class RegistryState:
    def __init__(self):
        self.blobs = {DIGEST: MANIFEST, OTHER_DIGEST: OTHER_MANIFEST}
        self.tags = {}
        self.puts = []
        self.gets = []
        self.auth_status = 200
        self.put_status = None
        self.rewrite_on_put = False
        self.omit_put_digest = False
        self.omit_get_digest = False
        self.omit_etag = False
        self.create_conflict = False


class Handler(BaseHTTPRequestHandler):
    state: RegistryState

    def log_message(self, *args):
        pass

    def send_body(self, status, body=b"", headers=None):
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/v2/auth":
            if self.state.auth_status != 200:
                self.send_body(self.state.auth_status, b'{"error":"unauthorized"}')
                return
            self.send_body(200, b'{"token":"test-token"}', {"Content-Type": "application/json"})
            return
        prefix = f"/v2/{REPOSITORY}/manifests/"
        if not parsed.path.startswith(prefix):
            self.send_body(404)
            return
        reference = urllib.parse.unquote(parsed.path[len(prefix):])
        self.state.gets.append(reference)
        if reference.startswith("sha256:"):
            body = self.state.blobs.get(reference)
            if body is None:
                self.send_body(404, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}')
                return
        else:
            digest = self.state.tags.get(reference)
            if digest is None:
                self.send_body(404, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}')
                return
            body = self.state.blobs[digest]
        digest = "sha256:" + hashlib.sha256(body).hexdigest()
        headers = {
            "Content-Type": "application/vnd.docker.distribution.manifest.v2+json",
        }
        if not self.state.omit_etag:
            headers["ETag"] = f'"{digest}"'
        if not self.state.omit_get_digest:
            headers["Docker-Content-Digest"] = digest
        self.send_body(200, body, headers)

    def do_PUT(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        parsed = urllib.parse.urlsplit(self.path)
        prefix = f"/v2/{REPOSITORY}/manifests/"
        if not parsed.path.startswith(prefix):
            self.send_body(404)
            return
        tag = urllib.parse.unquote(parsed.path[len(prefix):])
        headers = {name.lower(): value for name, value in self.headers.items()}
        self.state.puts.append((tag, body, headers))
        if self.state.put_status:
            self.send_body(self.state.put_status, b'{"error":"put failed"}')
            return
        current = self.state.tags.get(tag)
        if headers.get("if-none-match") == "*" and (current is not None or self.state.create_conflict):
            self.send_body(412, b'{"error":"tag already exists"}')
            return
        if "if-match" in headers:
            expected = headers["if-match"].strip('"')
            if current is None or expected != current:
                self.send_body(412, b'{"error":"tag changed"}')
                return
        stored = OTHER_MANIFEST if self.state.rewrite_on_put else body
        digest = "sha256:" + hashlib.sha256(stored).hexdigest()
        self.state.blobs[digest] = stored
        self.state.tags[tag] = digest
        response_headers = {} if self.state.omit_put_digest else {"Docker-Content-Digest": digest}
        self.send_body(201, b"", response_headers)


class PromoteImageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.state = RegistryState()
        handler = type("TestHandler", (Handler,), {"state": self.state})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.summary = self.directory / "summary"
        self.state.tags[SOURCE_TAG] = DIGEST
        self.env = {
            **os.environ,
            "REGISTRY_URL": f"http://127.0.0.1:{self.server.server_address[1]}",
            "REGISTRY": "test",
            "REPOSITORY": REPOSITORY,
            "DIGEST": DIGEST,
            "TAG": "main",
            "SOURCE_TAG": SOURCE_TAG,
            "ALLOW_INSECURE_REGISTRY": "1",
            "REGISTRY_USERNAME": "user",
            "REGISTRY_TOKEN": "pass",
            "GITHUB_STEP_SUMMARY": str(self.summary),
        }

    def run_script(self):
        return subprocess.run(
            [sys.executable, str(SCRIPT)],
            env=self.env, capture_output=True, text=True,
        )

    def test_promotes_exact_manifest_bytes(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.state.tags["main"], DIGEST)
        self.assertEqual(len(self.state.puts), 1)
        tag, body, headers = self.state.puts[0]
        self.assertEqual(tag, "main")
        self.assertEqual(body, MANIFEST)
        self.assertEqual(headers["if-none-match"], "*")
        self.assertIn(DIGEST, self.summary.read_text())

    def test_idempotent_promotion_skips_put(self):
        self.state.tags["main"] = DIGEST
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.state.puts, [])
        self.assertIn("unchanged", result.stdout)

    def test_existing_tag_is_replaced_with_if_match(self):
        self.state.tags["main"] = OTHER_DIGEST
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.state.tags["main"], DIGEST)
        _, _, headers = self.state.puts[0]
        self.assertEqual(headers["if-match"].strip('"'), OTHER_DIGEST)
        self.assertIn(OTHER_DIGEST, self.summary.read_text())

    def test_source_tag_mismatch_is_rejected(self):
        self.state.tags[SOURCE_TAG] = OTHER_DIGEST
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("immutable tag", result.stderr)

    def test_missing_source_tag_is_rejected(self):
        del self.state.tags[SOURCE_TAG]
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is not in the registry", result.stderr)

    def test_http_registry_requires_opt_in(self):
        self.env.pop("ALLOW_INSECURE_REGISTRY")
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("uses http", result.stderr)

    def test_existing_tag_without_etag_uses_previous_digest(self):
        self.state.tags["main"] = OTHER_DIGEST
        self.state.omit_etag = True
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.state.tags["main"], DIGEST)
        _, _, headers = self.state.puts[0]
        self.assertEqual(headers["if-match"], f'"{OTHER_DIGEST}"')

    def test_missing_registry_digest_header_is_rejected(self):
        self.state.omit_get_digest = True
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not include Docker-Content-Digest", result.stderr)

    def test_auth_failure_is_reported(self):
        self.state.auth_status = 401
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("registry authentication failed", result.stderr)

    def test_missing_source_is_reported(self):
        del self.state.blobs[DIGEST]
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is not in the registry", result.stderr)

    def test_source_digest_mismatch_is_rejected(self):
        self.state.blobs[DIGEST] = OTHER_MANIFEST
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source manifest hashes", result.stderr)

    def test_registry_rewrite_fails_final_verification(self):
        self.state.rewrite_on_put = True
        self.state.omit_put_digest = True
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("resolves to", result.stderr)

    def test_create_conflict_is_rejected(self):
        self.state.create_conflict = True
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HTTP 412", result.stderr)

    def test_put_failure_is_reported(self):
        self.state.put_status = 500
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HTTP 500", result.stderr)


if __name__ == "__main__":
    unittest.main()
