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

## Activate publishing after registry verification

Publication is disabled by default. Every non-dry-run request fails before
checkout unless the repository variable `QUAY_PUBLISH_ENABLED` is exactly
`true`. This prevents the first main-push run after merge from publishing before
registry controls are confirmed. Dry runs remain available while disabled.

A Quay administrator must verify both repositories' actual robot grants,
including team/default/inherited access, and effective immutability policies.
Confirm the `sha-<40 hex>` policy covers the workflow's SHA tags while `main`
remains mutable. HTTP 403 from the management API is not evidence that a policy
exists or is absent. Docker robot credentials and registry login do not confer
Quay management-API OAuth access.

After recording that verification in the release/change record, a maintainer
can activate publication using their existing authenticated GitHub CLI:

```bash
gh variable set QUAY_PUBLISH_ENABLED --body true --repo redhat-et/pricetag-metering
```

Set the value to `false` to suspend publication. The variable is an explicit
administrator confirmation gate; it does not independently inspect Quay or
prove absence of permissions elsewhere. No new custom GitHub token is required.

## Manual dispatch and dry runs

Manual dispatch defaults to `dry-run=true`. A dry run checks secret presence,
formatting, vetting, tests with PostgreSQL, an AMD64 image build, registry login,
an SPDX SBOM, the vulnerability gate, and existing SHA-tag compatibility. It
publishes no images or signed attestations and may run on a non-main ref.
`dry-run=false` requires `refs/heads/main`; another ref fails explicitly before
checkout or publication.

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

1. Build the image from digest-pinned base indexes and record its manifest
   digest. Export that loaded image to an archive, generate its SPDX SBOM, and
   scan the same archive. Fail on scanner/database errors or fixable HIGH or
   CRITICAL vulnerabilities before any image push. Unfixed vulnerabilities are
   outside this gate; this is not a claim that the image has no vulnerabilities.
2. Inspect `sha-<full commit SHA>` in **both** repositories. Every existing tag
   must equal the freshly built digest. Missing tags can be published; matching
   tags are left untouched. Any mismatch or registry access error stops the run
   before publishing anything. Neither registry can nominate a different image
   merely by already containing the SHA tag.
3. Use GitHub OIDC and the default workflow token to create Sigstore-signed
   SLSA build provenance and a separate signed SPDX SBOM attestation. Both bind
   both repository names to the built manifest digest. Signing failures stop
   publication. These records are stored with GitHub, not pushed as Quay OCI
   referrers; signing cannot rewrite the image or its digest.
4. Push only missing SHA tags. Inspect both resulting manifests and require
   both digests to equal each other **and the built digest**.
5. Record immutable image references in the Actions run summary. Confirm the
   GitHub `main` ref still equals the run's commit before moving mutable tags.
6. Attempt both `main` pushes and then inspect both `main` manifests, even if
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

## Verify signed provenance and SBOM

The workflow uses pinned Trivy 0.77.0 and `actions/attest`, with no custom
signing token or long-lived signing key. It uploads the SBOM, filtered scan
report, subject checksums, and signed bundles as a 90-day Actions artifact.
GitHub attestation records can be verified independently of the artifact
archive. Keep downloaded signed bundles with long-lived deployment/rollback
records; artifact retention is not an image expiration policy.

Before deploying a newly published digest, authenticate to the image registry
as required and verify both attestation types. Set the digest and commit from
the successful run summary, and the repository used by that deployment:

```bash
IMAGE='quay.io/redhat-et/pricetag-metering'
DIGEST='sha256:replace-with-verified-digest'
COMMIT='replace-with-full-source-commit'

for PREDICATE in https://slsa.dev/provenance/v1 https://spdx.dev/Document/v2.3; do
  gh attestation verify "oci://$IMAGE@$DIGEST" \
    --repo redhat-et/pricetag-metering \
    --signer-workflow redhat-et/pricetag-metering/.github/workflows/publish.yaml \
    --source-ref refs/heads/main --source-digest "$COMMIT" \
    --deny-self-hosted-runners --predicate-type "$PREDICATE" || exit 1
done
```

The same commands support `quay.io/modden/enmaas-metering-service` because both
aliases are subjects of each attestation. Use GitHub-backed verification (the
default), rather than `--bundle-from-oci`. Existing historical image digests
predating this workflow will not acquire attestations automatically. A digest
match alone establishes neither signing identity nor a vulnerability assessment.

## Retention and release decisions

Retain all `sha-*` tags while they are deployed, pinned in deployment repos, or
needed for rollback. This workflow never expires or deletes them. Do not apply
blanket tag pruning to these repositories. An administrator may remove a tag
only after confirming it has no deployment, rollback, or investigation
references in either distribution repository; immutable-tag removal requires
the registry's administrative process. Unreferenced layers follow Quay's
configured garbage-collection policy. There is no automated cleanup policy in
this PR.

Both Dockerfile bases use multi-architecture index digests, retaining native
AMD64 and ARM64 image selection. The builder uses the Go 1.26 series required
by `go.mod`, and the runtime uses patched UBI 9.9. The pinned compiler runs with
`GOTOOLCHAIN=local` so Go cannot silently fetch a different toolchain during
image builds. Refresh these pins in a reviewed PR and rerun the build, tests,
and vulnerability gate; tags beside the digest are descriptive, not floating
build inputs. Pins do not promise byte-for-byte reproducible images.

The scan gate uses `--ignore-unfixed` and `--severity HIGH,CRITICAL`, for both
OS and Go-library vulnerabilities. Repository ignore files are not applied.
Fixable findings must be remediated; do not suppress failures to publish an
image. The initial real scan found four fixable HIGH findings in `go-jose/v4`
and `x/net`; the dependency updates accompanying this workflow remediate them.

After administrator activation, publishing remains automatic on main.
Tag-only releases or an Actions environment with required reviewers are
governance changes for maintainers to consider separately. This PR deliberately
retains the existing main release policy and its exact-commit test gate.
Docs-only commits still publish: adding `paths-ignore` would change the promise
that main has a corresponding image and needs a separate release-policy
decision.

## Review coverage

This table accounts for every point in
[noyitz's review](https://github.com/redhat-et/pricetag-metering/pull/171#pullrequestreview-6162202464),
including the follow-ups and nits. Administrative verification is a prerequisite
for activation, not a completed setting change claimed by this PR.

| Feedback | Disposition |
| --- | --- |
| Restore deleted docs and correct PR description | Restored guide and updated description with actual behavior and test evidence. |
| Pin `METERING_IMAGE_DIGEST`; never deploy `:main` | Required in the guide and immutable-image run summary. |
| Untrusted reuse of a pre-existing SHA image | Every existing SHA digest must match the fresh build; mismatches fail before writes. |
| Restrict robot writes and enable SHA immutability | Administrator verification still required; publishing defaults off until `QUAY_PUBLISH_ENABLED=true` confirms it. |
| Verify both `:main` tags after moving them | Both pushes and manifest inspections run; failures report the expected digest and recovery procedure. |
| Dry run cannot prove write permission | Explicitly documented in guide, dry-run summary, and PR description; no mutating write probe. |
| Non-main publishing dispatch exits green | Explicit failure before checkout; non-main dry runs remain allowed. |
| Coordinate EnMaaS-opps migration or declare mirror-only | Additional mirror only; existing deployment pins remain supported. Repository/digest/pull-secret migration requires its own deployment PR. |
| SBOM | SPDX JSON inventories the exact loaded image before publication. |
| Provenance and signing | Separate Sigstore-signed GitHub provenance and SBOM attestations bind both image aliases to the built digest before any image push. |
| Vulnerability scan gate | Fixable HIGH/CRITICAL OS/library findings and scanner errors fail publication; real scan evidence exercises the policy. |
| Pin base images | Compatible Go/UBI multiarch index digests and a local-only compiler; security dependencies updated to pass the gate. |
| Define retention/cleanup | Retain SHA tags while referenced/deployed/needed for rollback; reviewed manual cleanup only. Security evidence artifacts retained 90 days. |
| Consider docs-only exclusions | Deliberate choice: keep an image for every main commit; no `paths-ignore` that changes the existing contract. |
| OCI version label is `main` | Label is the full source commit SHA. |
| Unused digest output | Consumed by final main-tag verification. |
| Duplicate Go tests | Deliberate gate: test the exact main merge/dispatch commit with PostgreSQL before publishing, independently of earlier PR tests. |
| Consider reviewer environment or tag-only releases | Deliberate choice: retain main-based publication after one-time administrator activation; per-release approvals or tags require a separate governance change. |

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
