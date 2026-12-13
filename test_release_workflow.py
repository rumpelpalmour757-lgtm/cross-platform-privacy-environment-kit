"""Keep the reusable, manually triggered release workflow intact across merges."""

import hashlib
import os
from pathlib import Path
import unittest

from environment_report import KIT_VERSION


ROOT = Path(__file__).resolve().parent
WORKFLOWS = ROOT / ".github" / "workflows"

# Pin the reviewed file rather than approximating the GitHub Actions YAML parser.
# Review any change (including action upgrades), then update the digest printed by
# this test only after checking the manual inputs, ref selection and test gate.
REVIEWED_RELEASE_SHA256 = "b08f128f0e68d12683b09c576d67d92618313eb5d95d30496a7eb3870ccf25a3"


def _is_publish_push(env):
    return (
        env.get("GITHUB_ACTIONS") == "true"
        and env.get("GITHUB_EVENT_NAME") == "push"
        and env.get("GITHUB_REF") == f"refs/heads/release/publish-v{KIT_VERSION}"
    )


class ReleaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        if not any((ROOT / marker).exists() for marker in (".github", ".git", ".gitattributes")):
            self.skipTest("Release archives exclude GitHub workflows")

    def test_manual_release_workflow_matches_reviewed_file(self):
        path = WORKFLOWS / "release.yml"
        self.assertTrue(path.is_file() and not path.is_symlink(), "Missing regular .github/workflows/release.yml")
        data = path.read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(
            hashlib.sha256(data).hexdigest(), REVIEWED_RELEASE_SHA256,
            "release.yml changed. Keep workflow_dispatch as the only trigger, require inputs.tag, "
            "default inputs.replace to false and use the existing tag or GITHUB_SHA. "
            "Do not merge a temporary publisher or pin a release version. For an intentional "
            "change, review the diff and update REVIEWED_RELEASE_SHA256 in test_release_workflow.py.",
        )

    def test_temporary_publisher_is_absent_from_normal_checkouts(self):
        for path in WORKFLOWS.iterdir():
            if path.name.lower() in {"publish-once.yml", "publish-once.yaml"}:
                self.assertTrue(
                    path.name == "publish-once.yml" and _is_publish_push(os.environ),
                    f"Remove {path.name} before merging. It belongs only on the temporary release branch.",
                )

    def test_temporary_publisher_exception_never_includes_pull_requests_or_main(self):
        push = {
            "GITHUB_ACTIONS": "true",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": f"refs/heads/release/publish-v{KIT_VERSION}",
        }
        self.assertTrue(_is_publish_push(push))
        self.assertFalse(_is_publish_push({}))
        for field, value in (
            ("GITHUB_ACTIONS", "false"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_EVENT_NAME", "workflow_dispatch"),
            ("GITHUB_REF", "refs/heads/main"),
            ("GITHUB_REF", "refs/heads/release/publish-v0.0.0"),
            ("GITHUB_REF", push["GITHUB_REF"] + "-copy"),
        ):
            with self.subTest(field=field, value=value):
                self.assertFalse(_is_publish_push({**push, field: value}))


if __name__ == "__main__":
    unittest.main()
