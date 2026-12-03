import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = '{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json"}'
DIGEST = "sha256:" + hashlib.sha256(MANIFEST.encode()).hexdigest()
OTHER_MANIFEST = '{"schemaVersion":2,"different":true}'

DOCKER = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
path = Path(os.environ['REGISTRY_STATE'])
state = json.loads(path.read_text())
args = sys.argv[1:]
if args[:1] == ['--config']:
    args = args[2:]
ref = args[-1]
if args[:3] == ['buildx', 'imagetools', 'inspect']:
    value = state.get(ref)
    if isinstance(value, dict):
        print(value['error'], file=sys.stderr)
        sys.exit(1)
    if value is None:
        print('manifest unknown', file=sys.stderr)
        sys.exit(1)
    sys.stdout.write(value)
elif args[:1] == ['push']:
    if state.get('fail_push') == ref:
        print('push failed', file=sys.stderr)
        sys.exit(1)
    state[ref] = state.get('push_manifest', os.environ['BUILT_MANIFEST'])
    path.write_text(json.dumps(state))
else:
    raise SystemExit('unexpected docker invocation: ' + repr(args))
'''


class PublishWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.state = self.directory / "registry.json"
        self.state.write_text("{}")
        docker = self.directory / "docker"
        docker.write_text(DOCKER)
        docker.chmod(0o755)
        self.output = self.directory / "output"
        self.summary = self.directory / "summary"
        self.env = {
            **os.environ,
            "PATH": str(self.directory) + os.pathsep + os.environ["PATH"],
            "RUNNER_TEMP": str(self.directory),
            "GITHUB_OUTPUT": str(self.output),
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "REGISTRY_STATE": str(self.state),
            "BUILT_MANIFEST": MANIFEST,
            "BUILT_DIGEST": DIGEST,
            "VERIFIED_DIGEST": DIGEST,
            "GITHUB_SHA": "a" * 40,
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REPOSITORY": "redhat-et/pricetag-metering",
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_RUN_ID": "123",
            "IMAGE": "quay.io/modden/enmaas-metering-service",
            "ORG_IMAGE": "quay.io/redhat-et/pricetag-metering",
            "EVENT_NAME": "workflow_dispatch",
            "DRY_RUN": "false",
        }
        workflow = yaml.safe_load((ROOT / ".github/workflows/publish.yaml").read_text())
        self.steps = {s.get("name"): s for s in workflow["jobs"]["publish"]["steps"]}

    def ref(self, org, tag="sha-" + "a" * 40):
        return self.env["ORG_IMAGE" if org else "IMAGE"] + ":" + tag

    def run_step(self, name, state=None):
        if state is not None:
            self.state.write_text(json.dumps(state))
        self.assertIn(name, list(self.steps), "missing workflow guard: " + name)
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", self.steps[name]["run"]],
            env=self.env, capture_output=True, text=True,
        )

    def test_existing_sha_must_match_fresh_build(self):
        for state in [
            {self.ref(False): OTHER_MANIFEST},
            {self.ref(True): OTHER_MANIFEST},
            {self.ref(False): OTHER_MANIFEST, self.ref(True): OTHER_MANIFEST},
        ]:
            with self.subTest(state=state):
                result = self.run_step("Check immutable tags", state)
                self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_missing_and_matching_sha_tags_are_safe_to_resume(self):
        for state in [{}, {self.ref(False): MANIFEST}, {self.ref(True): MANIFEST},
                      {self.ref(False): MANIFEST, self.ref(True): MANIFEST}]:
            with self.subTest(state=state):
                result = self.run_step("Check immutable tags", state)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(self.state.read_text()), state)

    def test_registry_authentication_failure_is_not_a_missing_tag(self):
        result = self.run_step("Check immutable tags", {self.ref(False): {"error": "unauthorized"}})
        self.assertNotEqual(result.returncode, 0)

    def test_both_matching_sha_tags_still_have_to_match_build(self):
        result = self.run_step("Record and verify digests", {
            self.ref(False): OTHER_MANIFEST, self.ref(True): OTHER_MANIFEST,
        })
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_matching_sha_tags_verify(self):
        result = self.run_step("Record and verify digests", {
            self.ref(False): MANIFEST, self.ref(True): MANIFEST,
        })
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("digest=" + DIGEST, self.output.read_text())

    def test_publish_from_non_main_ref_fails(self):
        self.env["GITHUB_REF"] = "refs/heads/feature"
        result = self.run_step("Validate publish request")
        self.assertNotEqual(result.returncode, 0)

    def test_dry_run_on_non_main_ref_is_allowed(self):
        self.env.update(GITHUB_REF="refs/heads/feature", DRY_RUN="true")
        result = self.run_step("Validate publish request")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_both_main_tags_are_moved_and_verified(self):
        result = self.run_step("Move and verify main tags", {})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        state = json.loads(self.state.read_text())
        for org in [False, True]:
            self.assertEqual(state[self.ref(org, "main")], MANIFEST)

    def test_first_push_failure_does_not_skip_second_or_verification(self):
        result = self.run_step("Move and verify main tags", {
            "fail_push": self.ref(False, "main"), self.ref(False, "main"): OTHER_MANIFEST,
        })
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(json.loads(self.state.read_text())[self.ref(True, "main")], MANIFEST)
        self.assertIn("::error::", result.stdout)
        self.assertIn(DIGEST, result.stdout)

    def test_second_push_failure_reports_divergence(self):
        result = self.run_step("Move and verify main tags", {"fail_push": self.ref(True, "main")})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("::error::", result.stdout)
        self.assertIn(DIGEST, result.stdout)

    def test_registry_manifest_rewrite_fails_final_verification(self):
        result = self.run_step("Move and verify main tags", {"push_manifest": OTHER_MANIFEST})
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
