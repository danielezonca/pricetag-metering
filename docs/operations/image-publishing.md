# Image publishing

`.github/workflows/publish.yaml` builds `linux/amd64` images on pushes to
`main` and supports manual dispatch. It publishes the same image to:

- `quay.io/modden/enmaas-metering-service`
- `quay.io/redhat-et/pricetag-metering`

The redhat-et repository is an additional distribution mirror. This PR does
not migrate existing deployments. In particular, EnMaaS-opps stage and prod
continue to use their configured modden repository and pinned digest;
app-sre environments have their own release repository. A deployment switch
requires a separate PR coordinating `METERING_IMAGE_REPOSITORY`,
`METERING_IMAGE_DIGEST`, and the destination repository's pull secret.

## Credentials and registry controls

The workflow uses separate Quay robots with repository-scoped **write** access:

| Repository | GitHub Actions secrets |
| --- | --- |
| `quay.io/modden/enmaas-metering-service` | `QUAY_USERNAME`, `QUAY_TOKEN` |
| `quay.io/redhat-et/pricetag-metering` | `QUAY_ORG_USERNAME`, `QUAY_ORG_TOKEN` |

Before enabling publication, a repository administrator must confirm each
robot's write permission in Quay. Restrict those robots to the corresponding
repository, remove unnecessary writers, and keep credentials in Actions
secrets. Authentication uses `--password-stdin` and separate Docker credential
directories; the workflow logs out after every run. Rotate exposed tokens.

Configure Quay tag immutability for `^sha-[0-9a-f]{40}$` in both repositories
where the registry supports that policy. Leave `main` mutable. Check the
effective policy before the first release; this workflow cannot configure or
prove these administrator-controlled settings. See the
[Quay immutable-tag documentation](https://docs.redhat.com/en/documentation/red_hat_quay/3.17/html/use_red_hat_quay/immutable-tag-overview).
The workflow also checks existing manifests before pushing and never
intentionally overwrites a full-SHA tag. Registry enforcement and restricted
writers are necessary to prevent concurrent writes outside this workflow.

## Manual dispatch and dry runs

Manual dispatch defaults to `dry-run=true`. A dry run checks secret presence,
formatting, vetting, tests with PostgreSQL, an AMD64 image build, registry login,
and existing SHA-tag compatibility. It publishes nothing and may run on a
non-main ref. `dry-run=false` requires `refs/heads/main`; another ref fails
explicitly before checkout or publication.

**A successful dry run does not prove repository write permission.** A read-only
robot can authenticate and pass a dry run. Verify the permission in Quay before
the first real publish. There is no scratch-tag write probe because a dry run
must not mutate either registry. A dry run can also fail on an existing SHA
digest mismatch; that is an integrity failure to investigate, not proof of bad
credentials.

## Release and trust policy

Formatting, vetting, tests, and the image build remain gates in the publishing
job even though the PR test workflow also tests the application. This ensures
the exact commit being published has passed those checks, including manual
dispatches. The OCI version and revision labels identify the full commit SHA.

1. Build the image and record its manifest digest.
2. Inspect `sha-<full commit SHA>` in **both** repositories. Every existing tag
   must equal the freshly built digest. Missing tags can be published; matching
   tags are left untouched. Any mismatch or registry access error stops the run
   before publishing anything. Neither registry can nominate a different image
   merely by already containing the SHA tag.
3. Push only missing SHA tags. Inspect both resulting manifests and require
   both digests to equal each other **and the built digest**.
4. Record immutable image references in the Actions run summary. Confirm the
   GitHub `main` ref still equals the run's commit before moving mutable tags.
5. Attempt both `main` pushes and then inspect both `main` manifests, even if
   either push failed. Require both manifests to equal the verified SHA digest.
   A push failure, missing manifest, or digest mismatch fails the run and adds
   remediation guidance to its log and summary.

Two registry updates are not atomic. A partial failure can leave `main` tags
different; the workflow detects that state rather than claiming a successful
release. Other writers and later runs can change mutable tags after verification.

Deployments must set **`METERING_IMAGE_DIGEST` to the digest in the immutable
image section of the run summary** and use `repository@sha256:...`. **Never
deploy `:main`**, including while recovering a partial publish. Confirm the
intended commit and workflow result before approving a deployment PR.

## Recover a partial publication

Keep the currently deployed digest pinned. Do not delete or overwrite a
`sha-*` tag to make a rerun pass.

- If one SHA push failed, rerun the workflow for the same main commit after
  restoring registry access. It can fill a missing tag only if the new build
  matches every existing SHA tag.
- If a rebuilt digest differs, publication fails closed. Floating base tags,
  build timestamps, and toolchain changes can make rebuilds differ; this
  workflow does not promise reproducible builds. Investigate the original run
  and artifacts. Prefer a new reviewed commit for a new build. A deliberately
  recovered artifact must come from independently verified build evidence,
  rather than trusting an arbitrary existing registry tag.
- If SHA tags disagree, stop and investigate access and image history in both
  registries. Do not automatically select either repository as authoritative.
- If only `main` promotion failed, the verified SHA references remain available.
  Check the latest GitHub main commit and its successful release first. Rerun
  the latest applicable workflow, or have an operator retag its verified digest
  in **both** Quay repositories and inspect both manifests afterward. Never
  promote an older run over a newer release. Quay's
  [tag operations guide](https://docs.quay.io/guides/tag-operations.html)
  describes retagging and inspecting tag history.

## Retention and follow-up hardening

Retain all `sha-*` tags while they are deployed, pinned in deployment repos, or
needed for rollback. This workflow never expires or deletes them. Do not apply
blanket tag pruning to these repositories. An administrator may remove a tag
only after confirming it has no deployment, rollback, or investigation
references in either distribution repository; immutable-tag removal requires
the registry's administrative process. Unreferenced layers follow Quay's
configured garbage-collection policy. There is no automated cleanup policy in
this PR.

This workflow does not yet produce SBOMs, signed provenance, signatures, or a
vulnerability-scan gate, and the Dockerfile's base tags are not digest-pinned.
These are explicit follow-ups, not properties established by matching digests.
Base-image pinning should retain multi-architecture support for native Podman
builds. Attestation/signing identity, scan severity and exception policy, and
refreshing pinned bases need a coordinated follow-up before consumers require
those guarantees. In particular, `buildx --load` here does not preserve registry
attestations; adding `--provenance` or `--sbom` alone is insufficient.

Publishing remains automatic on main; tag-only releases or an Actions
environment with required reviewers are governance changes for maintainers to
enable separately. Docs-only commits still publish: adding `paths-ignore`
would change the promise that main has a corresponding image and needs a
separate release-policy decision.

## Validate workflow changes

Run these checks on the remote AMD test host, not against production registries:

```bash
python3 -m venv /tmp/publish-workflow-tests
/tmp/publish-workflow-tests/bin/pip install PyYAML==6.0.3
/tmp/publish-workflow-tests/bin/python -m unittest discover -s tests -p test_publish_workflow.py -v
actionlint
```

The regression tests execute the workflow's Bash steps with controlled registry
responses. They cover digest mismatch refusal, safe retries, authentication
failure, invalid dispatch refs, partial promotion, and manifest rewrites. They
do not establish real Quay write permission or registry policy configuration.
