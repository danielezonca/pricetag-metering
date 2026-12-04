#!/usr/bin/env python3
"""Promote an OCI manifest digest to a mutable tag through the registry API.

The build job publishes the immutable ``sha-<commit>`` tag and exposes the
exact manifest digest. This script copies those manifest bytes from the
registry to the mutable tag, so promotion does not depend on the local Docker
image store rewriting the manifest. It verifies both the body hash and the
registry's ``Docker-Content-Digest`` header before and after the write.

The script sends ``If-None-Match: *`` when creating the tag and ``If-Match``
when replacing it. It prefers a strong ETag if the registry returns one; Quay
does not return ETags for manifest GETs, so the verified previous digest is
used as a best-effort ``If-Match`` validator instead. Quay ignores conditional
manifest writes, so the per-ref concurrency group, restricted writers, and the
post-write digest check remain the controls.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Mapping


ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    )
)
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
REPOSITORY_RE = re.compile(
    r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$"
)
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
MANIFEST_MEDIA_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}


class PromotionError(RuntimeError):
    """A promotion failed before the final verification could succeed."""


def header(headers: Mapping[str, str], name: str) -> str | None:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def request(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    data: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, method=method, headers=dict(headers or {}), data=data)
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()
    except urllib.error.URLError as exc:
        raise PromotionError(f"cannot reach {url}: {exc.reason}") from exc


def body_digest(body: bytes) -> str:
    return "sha256:" + hashlib.sha256(body).hexdigest()


def checked_digest(reference: str, status: int, headers: Mapping[str, str], body: bytes) -> str:
    if status in (401, 403):
        raise PromotionError(f"registry denied access to manifest {reference} (HTTP {status})")
    if status != 200:
        raise PromotionError(f"manifest {reference} returned HTTP {status}")
    digest = body_digest(body)
    registered = header(headers, "Docker-Content-Digest")
    if not registered:
        raise PromotionError(
            f"manifest {reference} response did not include Docker-Content-Digest"
        )
    if registered != digest:
        raise PromotionError(
            f"manifest {reference} body digest {digest} disagrees with registry digest {registered}"
        )
    return digest


def auth_token(base_url: str, registry: str, repository: str, username: str, password: str) -> str:
    query = urllib.parse.urlencode(
        {"service": registry, "scope": f"repository:{repository}:pull,push"}
    )
    credentials = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    status, _, body = request(
        f"{base_url}/v2/auth?{query}",
        headers={"Authorization": f"Basic {credentials}"},
    )
    if status != 200:
        raise PromotionError(f"registry authentication failed with HTTP {status}")
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        raise PromotionError("registry authentication returned invalid JSON") from exc
    token = payload.get("token") or payload.get("access_token")
    if not token:
        raise PromotionError("registry authentication returned no token")
    return token


def manifest_url(base_url: str, repository: str, reference: str) -> str:
    return (
        f"{base_url}/v2/{urllib.parse.quote(repository, safe='/')}"
        f"/manifests/{urllib.parse.quote(reference, safe=':')}"
    )


def fetch_manifest(
    base_url: str, repository: str, reference: str, token: str
) -> tuple[int, dict[str, str], bytes]:
    return request(
        manifest_url(base_url, repository, reference),
        headers={"Authorization": f"Bearer {token}", "Accept": ACCEPT},
    )


def put_manifest(
    base_url: str,
    repository: str,
    tag: str,
    token: str,
    body: bytes,
    media_type: str,
    previous_digest: str | None,
    etag: str | None,
) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": media_type,
    }
    if previous_digest is None:
        headers["If-None-Match"] = "*"
    else:
        # Prefer a strong ETag when the registry provides one. Quay currently
        # returns no ETag for manifest GETs; use the verified previous digest
        # as an opaque validator. Quay ignores the header, so the final re-read
        # is still the authoritative check.
        headers["If-Match"] = (
            etag if etag and not etag.startswith("W/") else f'"{previous_digest}"'
        )
    status, response_headers, response_body = request(
        manifest_url(base_url, repository, tag),
        method="PUT",
        headers=headers,
        data=body,
    )
    if status not in (200, 201, 202):
        detail = response_body[:300].decode("utf-8", "replace")
        raise PromotionError(f"manifest PUT {tag} returned HTTP {status}: {detail}")
    registered = header(response_headers, "Docker-Content-Digest")
    if registered and registered != body_digest(body):
        raise PromotionError(
            f"manifest PUT {tag} body digest {body_digest(body)} disagrees with registry digest {registered}"
        )
    return response_headers


def promote() -> None:
    base_url = os.environ.get("REGISTRY_URL", "https://quay.io").rstrip("/")
    registry = os.environ.get("REGISTRY", "quay.io")
    repository = os.environ.get("REPOSITORY", "")
    digest = os.environ.get("DIGEST", "")
    tag = os.environ.get("TAG", "main")
    source_tag = os.environ.get("SOURCE_TAG", "")
    username = os.environ.get("REGISTRY_USERNAME", "")
    password = os.environ.get("REGISTRY_TOKEN", "")

    if not DIGEST_RE.fullmatch(digest):
        raise PromotionError(f"invalid manifest digest: {digest!r}")
    if not REPOSITORY_RE.fullmatch(repository):
        raise PromotionError(f"invalid registry repository: {repository!r}")
    if not TAG_RE.fullmatch(tag):
        raise PromotionError(f"invalid tag: {tag!r}")
    if not TAG_RE.fullmatch(source_tag):
        raise PromotionError(f"invalid source tag: {source_tag!r}")
    parsed_url = urllib.parse.urlsplit(base_url)
    if (
        parsed_url.scheme not in ("http", "https")
        or not parsed_url.netloc
        or parsed_url.path not in ("", "/")
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise PromotionError(f"invalid REGISTRY_URL: {base_url!r}")
    if parsed_url.scheme == "http" and os.environ.get("ALLOW_INSECURE_REGISTRY") != "1":
        raise PromotionError(
            "REGISTRY_URL uses http; set ALLOW_INSECURE_REGISTRY=1 only for a local test registry"
        )
    if not repository or not username or not password:
        raise PromotionError("REPOSITORY, REGISTRY_USERNAME, and REGISTRY_TOKEN are required")

    token = auth_token(base_url, registry, repository, username, password)

    status, headers, source_body = fetch_manifest(base_url, repository, digest, token)
    if status == 404:
        raise PromotionError(f"source manifest {digest} is not in the registry")
    source_digest = checked_digest(digest, status, headers, source_body)
    if source_digest != digest:
        raise PromotionError(f"source manifest hashes to {source_digest}, expected {digest}")

    status, headers, source_tag_body = fetch_manifest(base_url, repository, source_tag, token)
    if status == 404:
        raise PromotionError(f"immutable tag {source_tag} is not in the registry")
    source_tag_digest = checked_digest(source_tag, status, headers, source_tag_body)
    if source_tag_digest != digest:
        raise PromotionError(
            f"immutable tag {source_tag} resolves to {source_tag_digest}, expected {digest}"
        )
    try:
        manifest = json.loads(source_tag_body)
    except json.JSONDecodeError as exc:
        raise PromotionError("source tag manifest is not valid JSON") from exc
    if not isinstance(manifest, dict):
        raise PromotionError("source tag manifest is not a JSON object")
    media_type = manifest.get("mediaType")
    if not isinstance(media_type, str) or media_type not in MANIFEST_MEDIA_TYPES:
        raise PromotionError(f"source tag manifest has unsupported mediaType: {media_type!r}")

    status, headers, body = fetch_manifest(base_url, repository, tag, token)
    previous: str | None = None
    etag: str | None = None
    if status == 200:
        previous = checked_digest(tag, status, headers, body)
        etag = header(headers, "ETag")
    elif status != 404:
        raise PromotionError(f"current {tag} manifest returned HTTP {status}")

    action = "unchanged" if previous == digest else "updated"
    if action == "updated":
        put_manifest(
            base_url,
            repository,
            tag,
            token,
            body=source_tag_body,
            media_type=media_type,
            previous_digest=previous,
            etag=etag,
        )

    status, headers, body = fetch_manifest(base_url, repository, tag, token)
    final = checked_digest(tag, status, headers, body)
    if final != digest:
        raise PromotionError(f"{tag} resolves to {final}, expected {digest}")

    print(f"{tag} {action}: {digest}")
    if previous:
        print(f"previous {tag}: {previous}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write("\n### Main tag promotion\n\n")
            handle.write(f"- digest: `{digest}`\n")
            if previous:
                handle.write(f"- previous: `{previous}`\n")
            handle.write(f"- action: {action}\n")


def main() -> int:
    try:
        promote()
    except PromotionError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
