import hashlib
import json
import os
import tempfile
import unittest
import warnings
import zipfile

from signer.validate_candidate import validate_candidate_archive


REPOSITORY = "nguyenhothanhtuan19101978-creator/MysticOS"
TAG = "v1.2.3"
SOURCE_SHA = "a" * 40
WORKFLOW_SHA = "b" * 40
RUN_ID = "123456789"
RUN_ATTEMPT = 1
WORKFLOW_PATH = ".github/workflows/mysticos-signed-release-provenance.yml"
ARTIFACT_NAME = f"mysticos-candidate-{TAG}-{RUN_ID}-{RUN_ATTEMPT}"
FILES = {
    "assets/app.js": b"fixture bundle asset",
    "favicon.svg": b"<svg/>",
    "nested/runtime.dat": b"runtime data",
}


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def fixture():
    integrity = {
        "schemaVersion": 2,
        "algorithm": "sha256",
        "sourceRevision": SOURCE_SHA,
        "coverage": {
            "root": "dist",
            "fileCount": len(FILES),
        },
        "files": [
            {"file": name, "hash": digest(raw), "bytes": len(raw)}
            for name, raw in sorted(FILES.items())
        ],
    }
    integrity_raw = (json.dumps(integrity, indent=2) + "\n").encode()
    provenance = {
        "schemaVersion": 2,
        "attestationType": "mysticos-build-provenance-v2",
        "sourceRevision": SOURCE_SHA,
        "buildEnvironment": {
            "nodeVersion": "v24.18.0",
            "platform": "linux",
            "architecture": "x64",
        },
        "buildCommand": "npm run build",
        "integrityManifest": {
            "file": "mysticos-build-integrity.json",
            "sha256": digest(integrity_raw),
            "verifiedFileCount": len(FILES),
        },
    }
    metadata = {
        "schemaVersion": 1,
        "repository": REPOSITORY,
        "tag": TAG,
        "sourceRef": "refs/tags/" + TAG,
        "sourceRevision": SOURCE_SHA,
        "workflowPath": WORKFLOW_PATH,
        "workflowRunId": RUN_ID,
        "workflowRunAttempt": RUN_ATTEMPT,
        "workflowSha": WORKFLOW_SHA,
        "artifactName": ARTIFACT_NAME,
        "createdAt": "2026-12-02T04:00:00.000Z",
    }
    entries = {
        "release-candidate.json": (json.dumps(metadata, indent=2) + "\n").encode(),
        "release-metadata/mysticos-build-integrity.json": integrity_raw,
        "release-metadata/mysticos-build-provenance.json": (json.dumps(provenance, indent=2) + "\n").encode(),
    }
    entries.update({"dist/" + name: raw for name, raw in FILES.items()})
    return entries


def expected():
    return {
        "repository": REPOSITORY,
        "tag": TAG,
        "run_id": RUN_ID,
        "run_attempt": RUN_ATTEMPT,
        "source_revision": SOURCE_SHA,
        "workflow_sha": WORKFLOW_SHA,
        "workflow_path": WORKFLOW_PATH,
        "artifact_name": ARTIFACT_NAME,
    }


class CandidateIntakeTests(unittest.TestCase):
    def make_archive(self, entries=None, extra_entries=()):
        values = fixture() if entries is None else entries
        handle = tempfile.NamedTemporaryFile(suffix=".zip", delete=False)
        handle.close()
        self.addCleanup(lambda: os.path.exists(handle.name) and os.unlink(handle.name))
        with zipfile.ZipFile(handle.name, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("dist/", b"")
            archive.writestr("release-metadata/", b"")
            for name, raw in values.items():
                archive.writestr(name, raw)
            for info, raw in extra_entries:
                archive.writestr(info, raw)
        return handle.name

    def test_accepts_candidate_with_complete_dist_inventory(self):
        result = validate_candidate_archive(self.make_archive(), expected())
        self.assertTrue(result["valid"])
        self.assertEqual(result["verifiedFileCount"], len(FILES))
        self.assertEqual(result["sourceRevision"], SOURCE_SHA)

    def test_accepts_static_and_nested_non_js_css_files(self):
        result = validate_candidate_archive(self.make_archive(), expected())
        self.assertEqual(result["verifiedFileCount"], 3)

    def test_rejects_wrong_source_revision_in_candidate_metadata(self):
        entries = fixture()
        metadata = json.loads(entries["release-candidate.json"])
        metadata["sourceRevision"] = "c" * 40
        entries["release-candidate.json"] = json.dumps(metadata).encode()
        with self.assertRaisesRegex(ValueError, "metadata does not match"):
            validate_candidate_archive(self.make_archive(entries), expected())

    def test_rejects_wrong_workflow_sha(self):
        entries = fixture()
        metadata = json.loads(entries["release-candidate.json"])
        metadata["workflowSha"] = "c" * 40
        entries["release-candidate.json"] = json.dumps(metadata).encode()
        with self.assertRaisesRegex(ValueError, "workflowSha"):
            validate_candidate_archive(self.make_archive(entries), expected())

    def test_rejects_path_traversal(self):
        with self.assertRaisesRegex(ValueError, "unsafe path"):
            validate_candidate_archive(self.make_archive(extra_entries=[("../escape.txt", b"no")]), expected())

    def test_rejects_duplicate_archive_entries(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            path = self.make_archive(extra_entries=[("dist/assets/app.js", b"duplicate")])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate_candidate_archive(path, expected())

    def test_rejects_symlink_entries(self):
        link = zipfile.ZipInfo("dist/assets/link.js")
        link.create_system = 3
        link.external_attr = (0o120777 << 16)
        with self.assertRaisesRegex(ValueError, "symlink or special"):
            validate_candidate_archive(self.make_archive(extra_entries=[(link, b"target")]), expected())

    def test_rejects_modified_static_file_bytes(self):
        entries = fixture()
        entries["dist/favicon.svg"] = b"<svg>tampered</svg>"
        with self.assertRaisesRegex(ValueError, "Dist file integrity verification failed"):
            validate_candidate_archive(self.make_archive(entries), expected())

    def test_rejects_unlisted_file_of_any_extension(self):
        entries = fixture()
        entries["dist/robots.txt"] = b"unlisted"
        with self.assertRaisesRegex(ValueError, "does not cover every regular file"):
            validate_candidate_archive(self.make_archive(entries), expected())

    def test_rejects_unexpected_release_metadata_file(self):
        entries = fixture()
        entries["release-metadata/unexpected.json"] = b"unexpected"
        with self.assertRaisesRegex(ValueError, "release-metadata directory contains unexpected files"):
            validate_candidate_archive(self.make_archive(entries), expected())

    def test_rejects_missing_manifest_file(self):
        entries = fixture()
        del entries["dist/nested/runtime.dat"]
        with self.assertRaisesRegex(ValueError, "references a missing dist file"):
            validate_candidate_archive(self.make_archive(entries), expected())

    def test_rejects_manifest_provenance_digest_mismatch(self):
        entries = fixture()
        integrity = json.loads(entries["release-metadata/mysticos-build-integrity.json"])
        integrity["files"][0]["bytes"] += 1
        entries["release-metadata/mysticos-build-integrity.json"] = json.dumps(integrity).encode()
        with self.assertRaisesRegex(ValueError, "manifest bytes do not match"):
            validate_candidate_archive(self.make_archive(entries), expected())

    def test_rejects_legacy_schema_v1(self):
        entries = fixture()
        provenance = json.loads(entries["release-metadata/mysticos-build-provenance.json"])
        provenance["schemaVersion"] = 1
        provenance["attestationType"] = "mysticos-build-provenance-v1"
        entries["release-metadata/mysticos-build-provenance.json"] = json.dumps(provenance).encode()
        with self.assertRaisesRegex(ValueError, "Unsupported build provenance schema"):
            validate_candidate_archive(self.make_archive(entries), expected())

    def test_rejects_missing_provenance(self):
        entries = fixture()
        del entries["release-metadata/mysticos-build-provenance.json"]
        with self.assertRaisesRegex(ValueError, "missing build integrity or provenance"):
            validate_candidate_archive(self.make_archive(entries), expected())


if __name__ == "__main__":
    unittest.main()
