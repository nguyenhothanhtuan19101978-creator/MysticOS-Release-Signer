#!/usr/bin/env python3
"""Fail-closed validation of an unsigned MysticOS release-candidate ZIP.

Validates the archive, authoritative run context, schema-v2 provenance and
integrity manifest, and every regular file emitted under dist/. Never extracts
or executes candidate contents.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import zipfile
from datetime import datetime, timezone
from typing import Any

MAX_ENTRIES = 20_000
MAX_TOTAL_UNCOMPRESSED = 1024 * 1024 * 1024
MAX_FILE_SIZE = 256 * 1024 * 1024
MAX_COMPRESSION_RATIO = 1_000
MAX_METADATA_SIZE = 64 * 1024
MAX_MANIFEST_SIZE = 8 * 1024 * 1024
MAX_PROVENANCE_SIZE = 64 * 1024
HEX_SHA = re.compile(r"^[a-f0-9]{40}$")
SHA256 = re.compile(r"^sha256:[a-f0-9]{64}$")
SAFE_PATH_PART = re.compile(r"^[A-Za-z0-9._@+-]+$")
TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


def _fail(message: str) -> None:
    raise ValueError(message)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail("JSON object contains a duplicate field: " + key)
        result[key] = value
    return result


def _json_bytes(raw: bytes, label: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(label + " must be valid UTF-8 JSON.") from exc


def _exact_keys(value: Any, expected: set[str], label: str) -> None:
    if not isinstance(value, dict) or set(value) != expected:
        _fail(label + " contains missing or unexpected fields.")


def _revision(value: Any, label: str) -> None:
    if not isinstance(value, str) or not HEX_SHA.fullmatch(value):
        _fail(label + " must be a full 40-character commit SHA.")


def _sha256(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _safe_dist_path(value: Any) -> bool:
    if not isinstance(value, str) or not value or value.startswith("/") or "\\" in value:
        return False
    if re.match(r"^[A-Za-z]:", value):
        return False
    parts = value.split("/")
    return all(part not in ("", ".", "..") and SAFE_PATH_PART.fullmatch(part) for part in parts)


def _validate_timestamp(value: Any) -> None:
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
        _fail("Candidate createdAt must be a canonical UTC timestamp.")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError("Candidate createdAt is invalid.") from exc
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        _fail("Candidate createdAt must be UTC.")


def _archive_members(archive: zipfile.ZipFile) -> tuple[dict[str, zipfile.ZipInfo], set[str]]:
    infos = archive.infolist()
    if not infos or len(infos) > MAX_ENTRIES:
        _fail("Candidate archive entry count is empty or exceeds the safety limit.")
    members: dict[str, zipfile.ZipInfo] = {}
    casefolded: set[str] = set()
    total_size = 0
    for info in infos:
        name = info.filename
        if not isinstance(name, str) or not name or "\\" in name:
            _fail("Candidate archive contains an invalid or backslash path.")
        if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
            _fail("Candidate archive contains an absolute path.")
        is_directory = info.is_dir() or name.endswith("/")
        normalized = name[:-1] if is_directory else name
        parts = normalized.split("/")
        if not normalized or any(part in ("", ".", "..") for part in parts):
            _fail("Candidate archive contains an unsafe path: " + name)
        if parts[0] not in ("release-candidate.json", "dist", "release-metadata"):
            _fail("Candidate archive contains an unexpected top-level path.")
        if parts[0] == "release-candidate.json" and (len(parts) != 1 or is_directory):
            _fail("Candidate metadata must be a regular root-level file.")
        if parts[0] == "release-metadata":
            if len(parts) == 1 and not is_directory:
                _fail("Candidate release-metadata entry is malformed.")
            if len(parts) > 1 and not all(SAFE_PATH_PART.fullmatch(part) for part in parts[1:]):
                _fail("Candidate archive contains an invalid release-metadata path.")
        if parts[0] == "dist":
            if len(parts) == 1 and not is_directory:
                _fail("Candidate dist entry is malformed.")
            if len(parts) > 1 and not all(SAFE_PATH_PART.fullmatch(part) for part in parts[1:]):
                _fail("Candidate archive contains an invalid dist path.")
        key = normalized.casefold()
        if normalized in members or key in casefolded:
            _fail("Candidate archive contains duplicate or case-colliding paths.")
        casefolded.add(key)
        mode = (info.external_attr >> 16) & 0xFFFF
        file_type = stat.S_IFMT(mode)
        allowed_types = (0, stat.S_IFDIR) if is_directory else (0, stat.S_IFREG)
        if file_type not in allowed_types:
            _fail("Candidate archive contains a symlink or special file.")
        if info.flag_bits & 0x1:
            _fail("Encrypted ZIP entries are not accepted.")
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            _fail("Candidate archive uses an unsupported compression method.")
        if info.file_size < 0 or info.file_size > MAX_FILE_SIZE:
            _fail("Candidate archive contains a file exceeding the size limit.")
        total_size += info.file_size
        if total_size > MAX_TOTAL_UNCOMPRESSED:
            _fail("Candidate archive exceeds the total uncompressed size limit.")
        if info.file_size and info.compress_size == 0:
            _fail("Candidate archive contains an invalid compressed-size record.")
        if info.compress_size and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
            _fail("Candidate archive exceeds the compression-ratio limit.")
        if not is_directory:
            members[normalized] = info
    if "release-candidate.json" not in members:
        _fail("Candidate metadata file is missing.")
    required = {
        "release-metadata/mysticos-build-integrity.json",
        "release-metadata/mysticos-build-provenance.json",
    }
    if not required.issubset(members):
        _fail("Candidate is missing build integrity or provenance metadata.")
    metadata_files = {path for path in members if path.startswith("release-metadata/")}
    if metadata_files != required:
        _fail("Candidate release-metadata directory contains unexpected files.")
    return members, set(members)


def validate_candidate_archive(archive_path: str, expected: dict[str, Any]) -> dict[str, Any]:
    required_expected = {
        "repository", "tag", "run_id", "run_attempt", "source_revision",
        "workflow_sha", "workflow_path", "artifact_name",
    }
    _exact_keys(expected, required_expected, "Expected GitHub run context")
    _revision(expected["source_revision"], "Expected source revision")
    _revision(expected["workflow_sha"], "Expected workflow revision")
    if not re.fullmatch(r"\d+", str(expected["run_id"])):
        _fail("Expected workflow run ID is invalid.")
    if not isinstance(expected["run_attempt"], int) or isinstance(expected["run_attempt"], bool) or expected["run_attempt"] < 1:
        _fail("Expected workflow run attempt is invalid.")

    try:
        archive = zipfile.ZipFile(archive_path, "r")
    except (OSError, zipfile.BadZipFile) as exc:
        raise ValueError("Candidate artifact is not a valid ZIP archive.") from exc

    with archive:
        members, file_paths = _archive_members(archive)

        def read_member(path: str, limit: int) -> bytes:
            info = members[path]
            if info.file_size > limit:
                _fail("Candidate metadata file exceeds its size limit: " + path)
            raw = archive.read(info)
            if len(raw) != info.file_size:
                _fail("Candidate ZIP entry length mismatch: " + path)
            return raw

        metadata_raw = read_member("release-candidate.json", MAX_METADATA_SIZE)
        metadata = _json_bytes(metadata_raw, "Candidate metadata")
        _exact_keys(metadata, {
            "schemaVersion", "repository", "tag", "sourceRef", "sourceRevision",
            "workflowPath", "workflowRunId", "workflowRunAttempt", "workflowSha",
            "artifactName", "createdAt",
        }, "Candidate metadata")
        if metadata["schemaVersion"] != 1:
            _fail("Unsupported candidate metadata schema.")
        expected_metadata = {
            "repository": expected["repository"],
            "tag": expected["tag"],
            "sourceRef": "refs/tags/" + expected["tag"],
            "sourceRevision": expected["source_revision"],
            "workflowPath": expected["workflow_path"],
            "workflowRunId": str(expected["run_id"]),
            "workflowRunAttempt": expected["run_attempt"],
            "workflowSha": expected["workflow_sha"],
            "artifactName": expected["artifact_name"],
        }
        for key, value in expected_metadata.items():
            if metadata.get(key) != value:
                _fail("Candidate metadata does not match GitHub run context: " + key)
        _validate_timestamp(metadata["createdAt"])

        integrity_raw = read_member("release-metadata/mysticos-build-integrity.json", MAX_MANIFEST_SIZE)
        provenance_raw = read_member("release-metadata/mysticos-build-provenance.json", MAX_PROVENANCE_SIZE)
        integrity = _json_bytes(integrity_raw, "Integrity manifest")
        provenance = _json_bytes(provenance_raw, "Build provenance")

        _exact_keys(provenance, {
            "schemaVersion", "attestationType", "sourceRevision",
            "buildEnvironment", "buildCommand", "integrityManifest",
        }, "Build provenance")
        if provenance["schemaVersion"] != 2 or provenance["attestationType"] != "mysticos-build-provenance-v2":
            _fail("Unsupported build provenance schema.")
        if provenance["sourceRevision"] != expected["source_revision"]:
            _fail("Build provenance source revision does not match the GitHub tag.")
        _exact_keys(provenance["buildEnvironment"], {"nodeVersion", "platform", "architecture"}, "Build environment")
        env = provenance["buildEnvironment"]
        if (not isinstance(env["nodeVersion"], str) or
                not re.match(r"^v\d+\.\d+\.\d+", env["nodeVersion"]) or
                not isinstance(env["platform"], str) or not env["platform"].strip() or
                not isinstance(env["architecture"], str) or not env["architecture"].strip()):
            _fail("Build environment metadata is invalid.")
        if provenance["buildCommand"] != "npm run build":
            _fail("Build provenance command is not approved.")

        reference = provenance["integrityManifest"]
        _exact_keys(reference, {"file", "sha256", "verifiedFileCount"}, "Provenance integrity reference")
        if (reference["file"] != "mysticos-build-integrity.json" or
                not isinstance(reference["sha256"], str) or not SHA256.fullmatch(reference["sha256"]) or
                not isinstance(reference["verifiedFileCount"], int) or isinstance(reference["verifiedFileCount"], bool) or
                reference["verifiedFileCount"] < 1):
            _fail("Provenance integrity reference is invalid.")
        if _sha256(integrity_raw) != reference["sha256"]:
            _fail("Integrity manifest bytes do not match the provenance digest.")

        _exact_keys(integrity, {"schemaVersion", "algorithm", "sourceRevision", "coverage", "files"}, "Integrity manifest")
        _exact_keys(integrity["coverage"], {"root", "fileCount"}, "Integrity coverage")
        if (integrity["schemaVersion"] != 2 or integrity["algorithm"] != "sha256" or
                integrity["sourceRevision"] != expected["source_revision"] or
                integrity["coverage"]["root"] != "dist" or
                not isinstance(integrity["files"], list) or not integrity["files"] or
                not isinstance(integrity["coverage"]["fileCount"], int) or isinstance(integrity["coverage"]["fileCount"], bool) or
                integrity["coverage"]["fileCount"] != len(integrity["files"]) or
                len(integrity["files"]) != reference["verifiedFileCount"]):
            _fail("Integrity manifest metadata or coverage is invalid.")

        listed_files: set[str] = set()
        for entry in integrity["files"]:
            _exact_keys(entry, {"file", "hash", "bytes"}, "Integrity file entry")
            file_name = entry["file"]
            if not _safe_dist_path(file_name) :
                _fail("Integrity manifest contains an invalid file path.")
            if file_name in listed_files:
                _fail("Integrity manifest contains a duplicate file.")
            listed_files.add(file_name)
            archive_path = "dist/" + file_name
            if archive_path not in file_paths:
                _fail("Integrity manifest references a missing dist file: " + file_name)
            if not isinstance(entry["hash"], str) or not SHA256.fullmatch(entry["hash"]):
                _fail("Integrity manifest contains an invalid SHA-256 digest.")
            if not isinstance(entry["bytes"], int) or isinstance(entry["bytes"], bool) or entry["bytes"] < 0:
                _fail("Integrity manifest contains an invalid file byte length.")
            raw = read_member(archive_path, MAX_FILE_SIZE)
            if len(raw) != entry["bytes"] or _sha256(raw) != entry["hash"]:
                _fail("Dist file integrity verification failed: " + file_name)

        actual_dist_files = {
            path[len("dist/"):] for path in file_paths
            if path.startswith("dist/")
        }
        if actual_dist_files != listed_files:
            _fail("Integrity manifest does not cover every regular file in dist.")

    return {
        "valid": True,
        "repository": expected["repository"],
        "tag": expected["tag"],
        "sourceRevision": expected["source_revision"],
        "workflowRunId": str(expected["run_id"]),
        "workflowRunAttempt": expected["run_attempt"],
        "artifactName": expected["artifact_name"],
        "verifiedFileCount": len(listed_files),
        "integrityManifestSha256": _sha256(integrity_raw),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True, type=int)
    parser.add_argument("--source-revision", required=True)
    parser.add_argument("--workflow-sha", required=True)
    parser.add_argument("--workflow-path", required=True)
    parser.add_argument("--artifact-name", required=True)
    args = parser.parse_args()
    expected = {
        "repository": args.repository,
        "tag": args.tag,
        "run_id": args.run_id,
        "run_attempt": args.run_attempt,
        "source_revision": args.source_revision,
        "workflow_sha": args.workflow_sha,
        "workflow_path": args.workflow_path,
        "artifact_name": args.artifact_name,
    }
    try:
        result = validate_candidate_archive(args.archive, expected)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print("[candidate-intake] FAIL:", str(exc))
        return 1
    print("[candidate-intake] PASS:", json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
