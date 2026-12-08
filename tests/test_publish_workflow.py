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
import hashlib, json, os, sys
from pathlib import Path
path = Path(os.environ['REGISTRY_STATE'])
state = json.loads(path.read_text())
args = sys.argv[1:]
if args[:1] == ['--config']:
    args = args[2:]
if 'DOCKER_INVOCATIONS_LOG' in os.environ:
    with open(os.environ['DOCKER_INVOCATIONS_LOG'], 'a') as log:
        log.write(json.dumps(args) + '\n')
if 'DOCKER_ARGS_LOG' in os.environ and args[:2] == ['buildx', 'build']:
    Path(os.environ['DOCKER_ARGS_LOG']).write_text(json.dumps(args))
if args[:2] == ['buildx', 'build']:
    output = args[args.index('--output') + 1]
    destination = next(part.split('=', 1)[1] for part in output.split(',') if part.startswith('dest='))
    Path(destination).write_text('docker archive')
    metadata = Path(args[args.index('--metadata-file') + 1])
    metadata.write_text(json.dumps({'containerimage.digest': os.environ['BUILT_DIGEST']}))
    sys.exit(0)
if args[:1] == ['load']:
    assert args[1] == '--input', args
    assert Path(args[2]).read_text() == 'docker archive', args
    sys.exit(0)
if args[:2] == ['image', 'inspect']:
    sys.exit(0)
ref = args[-1]
if args[:3] == ['buildx', 'imagetools', 'inspect']:
    value = state.get(ref)
    if isinstance(value, dict):
        print(value['error'], file=sys.stderr)
        sys.exit(1)
    if value is None:
        print('manifest unknown', file=sys.stderr)
        sys.exit(1)
    if '--format' in args:
        sys.stdout.write('sha256:' + hashlib.sha256(value.encode()).hexdigest())
    else:
        sys.stdout.write(value)
elif args[:1] == ['push']:
    if state.get('fail_push') == ref:
        print('push failed', file=sys.stderr)
        sys.exit(1)
    state[ref] = state.get('push_manifest', os.environ['BUILT_MANIFEST'])
    path.write_text(json.dumps(state))
elif args[:1] == ['save']:
    Path(args[args.index('--output') + 1]).write_text(os.environ['BUILT_MANIFEST'])
else:
    raise SystemExit('unexpected docker invocation: ' + repr(args))
'''

GH = r'''#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
if args[:2] == ['workflow', 'run']:
    if os.environ.get('GH_WORKFLOW_FAILURE'):
        print('dispatch failure', file=sys.stderr)
        sys.exit(1)
    print('dispatched')
    sys.exit(0)
assert args[:1] == ['api'], args
assert '--jq' in args, args
if os.environ.get('GH_FAILURE'):
    print('api failure', file=sys.stderr)
    sys.exit(1)
print(os.environ.get('REMOTE_MAIN_SHA', os.environ['GITHUB_SHA']))
'''

TRIVY = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
assert args[0] == 'image', args
source = Path(args[args.index('--input') + 1])
assert source.read_text() == os.environ['BUILT_MANIFEST']
output = Path(args[args.index('--output') + 1])
if args[args.index('--format') + 1] == 'spdx-json':
    if os.environ.get('SBOM_FAILURE'):
        sys.exit(2)
    output.write_text(json.dumps({'spdxVersion': 'SPDX-2.3', 'packages': []}))
else:
    assert args[args.index('--severity') + 1] == 'HIGH,CRITICAL', args
    assert args[args.index('--scanners') + 1] == 'vuln', args
    assert args[args.index('--exit-code') + 1] == '1', args
    assert '--ignore-unfixed' in args, args
    output.write_text(json.dumps({'Results': []}))
    sys.exit(int(os.environ.get('SCAN_EXIT', '0')))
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
        gh = self.directory / "gh"
        gh.write_text(GH)
        gh.chmod(0o755)
        trivy = self.directory / "trivy"
        trivy.write_text(TRIVY)
        trivy.chmod(0o755)
        self.output = self.directory / "output"
        self.summary = self.directory / "summary"
        self.env = {
            **os.environ,
            "PATH": str(self.directory) + os.pathsep + os.environ["PATH"],
            "RUNNER_TEMP": str(self.directory),
            "GITHUB_OUTPUT": str(self.output),
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "REGISTRY_STATE": str(self.state),
            "DOCKER_ARGS_LOG": str(self.directory / "docker-args.json"),
            "DOCKER_INVOCATIONS_LOG": str(self.directory / "docker-invocations.jsonl"),
            "BUILT_MANIFEST": MANIFEST,
            "BUILT_DIGEST": DIGEST,
            "SOURCE_SHA": "a" * 40,
            "GITHUB_SHA": "a" * 40,
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REPOSITORY": "redhat-et/pricetag-metering",
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_RUN_ID": "123",
            "IMAGE": "quay.io/redhat-et/pricetag-metering",
            "EVENT_NAME": "workflow_dispatch",
            "DRY_RUN": "false",
            "PUBLISH_ENABLED": "true",
        }
        self.workflow = yaml.safe_load((ROOT / ".github/workflows/publish.yaml").read_text())
        self.steps = {}
        names = []
        for job in self.workflow["jobs"].values():
            for step in job.get("steps", []):
                if "name" in step:
                    names.append(step["name"])
                    self.steps[step["name"]] = step
        self.assertEqual(len(names), len(set(names)), "workflow step names must be unique across jobs")

    def ref(self, tag="sha-" + "a" * 40):
        return self.env["IMAGE"] + ":" + tag

    def run_step(self, name, state=None):
        if state is not None:
            self.state.write_text(json.dumps(state))
        self.assertIn(name, list(self.steps), "missing workflow guard: " + name)
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", self.steps[name]["run"]],
            env=self.env, capture_output=True, text=True,
        )

    def test_existing_sha_must_match_fresh_build(self):
        result = self.run_step("Check immutable tags", {self.ref(): OTHER_MANIFEST})
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_missing_and_matching_sha_tags_are_safe_to_resume(self):
        for state in [{}, {self.ref(): MANIFEST}]:
            with self.subTest(state=state):
                result = self.run_step("Check immutable tags", state)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(self.state.read_text()), state)

    def test_registry_authentication_failure_is_not_a_missing_tag(self):
        result = self.run_step("Check immutable tags", {self.ref(): {"error": "unauthorized"}})
        self.assertNotEqual(result.returncode, 0)

    def test_matching_sha_tag_still_has_to_match_build(self):
        result = self.run_step("Record and verify digests", {
            self.ref(): OTHER_MANIFEST,
        })
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_matching_sha_tag_verifies(self):
        result = self.run_step("Record and verify digests", {
            self.ref(): MANIFEST,
        })
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("digest=" + DIGEST, self.output.read_text())

    def test_digest_hashing_uses_exact_manifest_bytes(self):
        manifest = MANIFEST + "\n"
        digest = "sha256:" + hashlib.sha256(manifest.encode()).hexdigest()
        self.env.update(BUILT_MANIFEST=manifest, BUILT_DIGEST=digest, VERIFIED_DIGEST=digest)
        result = self.run_step("Record and verify digests", {self.ref(): manifest})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("digest=" + digest, self.output.read_text())

    def test_build_disables_buildx_attestations_and_records_digest(self):
        self.env["SOURCE_DATE_EPOCH"] = "1700000000"
        result = self.run_step("Build image")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("digest=" + DIGEST, self.output.read_text())
        args = json.loads((self.directory / "docker-args.json").read_text())
        self.assertIn("--provenance=false", args)
        self.assertIn("--sbom=false", args)
        self.assertNotIn("--build-arg", args)
        self.assertEqual(args[args.index("--platform") + 1], "linux/amd64")
        output = args[args.index("--output") + 1]
        self.assertTrue(output.startswith("type=docker,dest="), output)
        self.assertIn("rewrite-timestamp=true", output)
        invocations = [
            json.loads(line)
            for line in (self.directory / "docker-invocations.jsonl").read_text().splitlines()
        ]
        archive = output.split("dest=", 1)[1].split(",", 1)[0]
        self.assertIn(["load", "--input", archive], invocations)
        self.assertIn(["image", "inspect", self.ref()], invocations)

    def test_build_uses_container_driver_for_file_export(self):
        steps = {step.get("name"): step for step in self.workflow["jobs"]["build"]["steps"]}
        setup = steps["Set up buildx builder"]["run"]
        self.assertIn("--driver docker-container", setup)
        self.assertIn("docker buildx inspect --bootstrap", setup)

    def test_registry_credentials_are_loaded_only_on_main(self):
        steps = {step.get("name"): step for step in self.workflow["jobs"]["build"]["steps"]}
        for name in ["Check publish credentials", "Log in to Quay", "Check immutable tags"]:
            self.assertEqual(steps[name].get("if"), "github.ref == 'refs/heads/main'")
        self.assertIn("Read commit timestamp", steps)
        self.assertEqual(
            steps["Build image"]["env"]["SOURCE_DATE_EPOCH"],
            "${{ steps.revision.outputs.epoch }}",
        )

    def test_non_main_dry_run_does_not_claim_registry_credentials(self):
        self.env.update(GITHUB_REF="refs/heads/feature", DRY_RUN="true")
        result = self.run_step("Record dry-run outcome")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        summary = self.summary.read_text()
        self.assertIn("credentials were not loaded", summary)
        self.assertNotIn("logged in to the registry", summary)

    def test_build_rejects_invalid_metadata_digest(self):
        self.env["BUILT_DIGEST"] = "not-a-digest"
        result = self.run_step("Build image")
        self.assertNotEqual(result.returncode, 0)

    def test_publish_from_non_main_ref_fails(self):
        self.env["GITHUB_REF"] = "refs/heads/feature"
        result = self.run_step("Validate publish request")
        self.assertNotEqual(result.returncode, 0)

    def test_dry_run_on_non_main_ref_is_allowed(self):
        self.env.update(GITHUB_REF="refs/heads/feature", DRY_RUN="true")
        result = self.run_step("Validate publish request")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_publication_requires_explicit_registry_policy_confirmation(self):
        for event in ["push", "workflow_dispatch"]:
            with self.subTest(event=event):
                self.env.update(EVENT_NAME=event, PUBLISH_ENABLED="")
                result = self.run_step("Validate publish request")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("QUAY_PUBLISH_ENABLED", result.stdout)

    def test_dry_run_remains_available_before_registry_activation(self):
        self.env.update(PUBLISH_ENABLED="", DRY_RUN="true")
        result = self.run_step("Validate publish request")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_stale_main_promotion_is_skipped(self):
        self.env["REMOTE_MAIN_SHA"] = "b" * 40
        result = self.run_step("Check main is still the run commit")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("stale=true", self.output.read_text())
        self.assertIn("skipping", result.stdout)
        self.assertIn("Main promotion skipped", self.summary.read_text())

    def test_current_main_promotion_continues(self):
        result = self.run_step("Check main is still the run commit")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("stale=false", self.output.read_text())

    def test_main_check_fails_on_api_error(self):
        self.env["GH_FAILURE"] = "1"
        result = self.run_step("Check main is still the run commit")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot read the GitHub main ref", result.stdout)

    def test_main_check_rejects_empty_ref(self):
        self.env["REMOTE_MAIN_SHA"] = ""
        result = self.run_step("Check main is still the run commit")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("empty main ref", result.stdout)

    def test_post_promotion_main_advance_fails(self):
        self.env["REMOTE_MAIN_SHA"] = "b" * 40
        result = self.run_step("Verify main did not advance during promotion")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("main advanced", result.stdout)

    def test_post_promotion_main_stable(self):
        result = self.run_step("Verify main did not advance during promotion")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_promote_job_uses_registry_api(self):
        promote = self.workflow["jobs"]["promote"]
        steps = {step.get("name"): step for step in promote["steps"]}
        self.assertTrue(promote["steps"][0]["uses"].startswith("actions/checkout@"))
        self.assertEqual(promote["steps"][0]["with"]["ref"], "${{ github.sha }}")
        step = steps["Promote verified digest to main"]
        self.assertEqual(step["env"]["DIGEST"], "${{ needs.build.outputs.verified_digest }}")
        self.assertEqual(step["env"]["SOURCE_TAG"], "sha-${{ github.sha }}")
        self.assertEqual(step["env"]["REGISTRY_USERNAME"], "${{ secrets.QUAY_PROMOTE_USERNAME }}")
        self.assertEqual(step["env"]["REGISTRY_TOKEN"], "${{ secrets.QUAY_PROMOTE_TOKEN }}")
        self.assertEqual(step["run"], "python3 scripts/promote_image.py")
        self.assertEqual(promote["environment"], "release")
        self.assertEqual(promote["permissions"]["actions"], "write")
        self.assertEqual(
            self.workflow["jobs"]["build"]["env"]["IMAGE"],
            "quay.io/" + step["env"]["REPOSITORY"],
        )
        self.assertNotIn("Log in to Quay (promotion)", steps)

    def test_security_evidence_upload_fails_when_empty(self):
        steps = {step.get("name"): step for step in self.workflow["jobs"]["build"]["steps"]}
        self.assertEqual(
            steps["Retain release security evidence"]["with"]["if-no-files-found"],
            "error",
        )

    def test_clean_image_produces_sbom_and_scan_report(self):
        result = self.run_step("Generate SBOM and enforce vulnerability policy")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads((self.directory / "image.spdx.json").read_text())["spdxVersion"], "SPDX-2.3")
        self.assertTrue((self.directory / "metering.vulnerabilities.json").is_file())

    def test_vulnerable_image_fails_the_security_gate(self):
        self.env["SCAN_EXIT"] = "1"
        result = self.run_step("Generate SBOM and enforce vulnerability policy")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.directory / "metering.vulnerabilities.json").is_file())
        self.assertEqual(json.loads(self.state.read_text()), {})

    def test_scanner_error_is_not_treated_as_a_clean_image(self):
        self.env["SCAN_EXIT"] = "2"
        result = self.run_step("Generate SBOM and enforce vulnerability policy")
        self.assertNotEqual(result.returncode, 0)

    def test_sbom_failure_stops_the_security_gate(self):
        self.env["SBOM_FAILURE"] = "1"
        result = self.run_step("Generate SBOM and enforce vulnerability policy")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.directory / "metering.vulnerabilities.json").exists())

    def test_attestation_subject_binds_image_to_the_build(self):
        result = self.run_step("Prepare attestation subjects")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        records = (self.directory / "image-subjects.sha256").read_text().splitlines()
        self.assertEqual(records, [
            DIGEST.removeprefix("sha256:") + "  quay.io/redhat-et/pricetag-metering",
        ])

    def test_security_and_both_attestations_precede_publication(self):
        names = list(self.steps)
        first_push = names.index("Push full-SHA tag")
        for name in ["Generate SBOM and enforce vulnerability policy", "Sign build provenance", "Sign image SBOM"]:
            self.assertIn(name, names)
            self.assertLess(names.index(name), first_push)
        for name in ["Sign build provenance", "Sign image SBOM"]:
            self.assertEqual(self.steps[name]["with"]["subject-checksums"], "${{ runner.temp }}/image-subjects.sha256")
            self.assertEqual(self.steps[name]["with"]["push-to-registry"], False)
            self.assertEqual(self.steps[name]["with"]["create-storage-record"], False)

    def test_partial_signing_failure_keeps_available_bundle(self):
        bundle = self.directory / "completed-provenance.json"
        bundle.write_text('{"signed":true}')
        self.env.update(PROVENANCE_BUNDLE=str(bundle), SBOM_BUNDLE=str(self.directory / "failed-sbom-output.json"))
        result = self.run_step("Collect signed release evidence")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.directory / "provenance.sigstore.json").read_text(), '{"signed":true}')
        self.assertFalse((self.directory / "sbom.sigstore.json").exists())

    def test_source_and_image_sboms_use_a_separate_artifact(self):
        build_steps = {step.get("name"): step for step in self.workflow["jobs"]["build"]["steps"]}
        source = build_steps["Generate source SBOM"]
        self.assertTrue(source["uses"].startswith("anchore/sbom-action@"))
        self.assertEqual(source["with"]["output-file"], "${{ runner.temp }}/source.spdx.json")
        self.assertEqual(source["with"]["upload-artifact"], False)
        self.assertEqual(source["with"]["upload-release-assets"], False)

        verify = build_steps["Verify SBOM files"]["run"]
        self.assertIn("source.spdx.json", verify)
        self.assertIn("image.spdx.json", verify)

        upload = build_steps["Upload SBOM artifact"]
        self.assertEqual(
            upload["with"]["name"],
            "metering-sbom-${{ env.SOURCE_SHA }}-${{ github.run_attempt }}",
        )
        self.assertEqual(upload["with"]["if-no-files-found"], "error")
        self.assertIn("source.spdx.json", upload["with"]["path"])
        self.assertIn("image.spdx.json", upload["with"]["path"])
        self.assertNotIn("Sign source SBOM", build_steps)

        security = build_steps["Retain release security evidence"]
        self.assertEqual(
            security["with"]["name"],
            "metering-security-${{ env.SOURCE_SHA }}-${{ github.run_attempt }}",
        )
        self.assertIn("image.spdx.json", security["with"]["path"])

    def test_manual_dispatch_accepts_a_reachable_source_commit(self):
        triggers = self.workflow.get("on", self.workflow.get(True))
        commit = triggers["workflow_dispatch"]["inputs"]["commit"]
        self.assertEqual(commit["type"], "string")
        self.assertEqual(commit["required"], False)

        build = self.workflow["jobs"]["build"]
        self.assertEqual(build["env"]["SOURCE_SHA"], "${{ inputs.commit || github.sha }}")
        build_steps = {step.get("name"): step for step in build["steps"]}
        checkout = next(step for step in build["steps"] if step.get("uses", "").startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["fetch-depth"], 0)
        validation = build_steps["Validate source commit"]["run"]
        self.assertIn("git merge-base --is-ancestor", validation)
        self.assertIn("git checkout --detach", validation)
        self.assertLess(
            list(build_steps).index("Validate source commit"),
            list(build_steps).index("Build image"),
        )
        self.assertLess(
            list(build_steps).index("Validate source commit"),
            list(build_steps).index("Generate source SBOM"),
        )
        self.assertIn("$SOURCE_SHA", build_steps["Build image"]["run"])
        self.assertIn("sha-$SOURCE_SHA", build_steps["Build image"]["run"])

    def test_manual_dispatch_never_moves_main(self):
        promote = self.workflow["jobs"]["promote"]
        self.assertIn("github.event_name == 'push'", promote["if"])
        self.assertNotIn("workflow_dispatch", promote["if"])

    def test_every_commit_builds_and_promotion_is_serialized_per_ref(self):
        self.assertNotIn("concurrency", self.workflow)
        build = self.workflow["jobs"]["build"]
        promote = self.workflow["jobs"]["promote"]
        self.assertEqual(build["concurrency"]["group"], "publish-build-${{ inputs.commit || github.sha }}")
        self.assertEqual(build["concurrency"]["cancel-in-progress"], False)
        self.assertEqual(promote["concurrency"]["group"], "publish-promote-${{ github.ref }}")
        self.assertEqual(promote["concurrency"]["cancel-in-progress"], False)
        self.assertEqual(promote["needs"], "build")
        self.assertEqual(build["outputs"]["digest"], "${{ steps.build.outputs.digest }}")
        self.assertEqual(build["outputs"]["verified_digest"], "${{ steps.verify_digest.outputs.digest }}")


if __name__ == "__main__":
    unittest.main()
