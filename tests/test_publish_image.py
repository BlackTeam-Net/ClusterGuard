import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".forgejo/scripts/publish-image.sh"


class PublishImageTest(unittest.TestCase):
    def test_workflow_only_triggers_on_main_push(self):
        workflow = (ROOT / ".forgejo/workflows/image.yml").read_text()
        trigger = workflow.split("\non:\n", 1)[1].split("\njobs:\n", 1)[0]
        self.assertEqual(trigger.strip(), "push:\n    branches:\n      - main")

    def test_checkout_maps_automatic_token_context(self):
        workflow = (ROOT / ".forgejo/workflows/image.yml").read_text()
        checkout = workflow.split("- name: Check out the exact revision", 1)[1]
        checkout = checkout.split("- name: Build and publish", 1)[0]
        self.assertIn("FORGEJO_TOKEN: ${{ github.token }}", checkout)
        self.assertIn('test -n "$FORGEJO_TOKEN"', checkout)

    def test_build_and_cleanup(self):
        self.run_pipeline()

    def test_failed_wait_still_cleans_up(self):
        self.run_pipeline(fail_wait=True)

    def test_bad_checksum_never_executes_kubectl(self):
        self.run_pipeline(bad_checksum=True)

    def test_failed_download_never_executes_kubectl(self):
        self.run_pipeline(fail_download=True)

    def test_denied_permissions_stop_before_pod_creation(self):
        for permission in ("create pods", "get pods/exec", "create pods/exec"):
            with self.subTest(permission=permission):
                self.run_pipeline(denied=permission)

    def run_pipeline(self, fail_wait=False, bad_checksum=False, fail_download=False, denied=""):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            mock = path / "kubectl"
            mock.write_text("""#!/bin/sh
echo "$*" >> "$MOCK_LOG"
case " $* " in
  *" auth can-i "*)
    case " $* " in
      *" auth can-i create pods --quiet "*) test "$MOCK_DENIED" != "create pods" ;;
      *" auth can-i get pods --subresource=exec "*) test "$MOCK_DENIED" != "get pods/exec" ;;
      *" auth can-i create pods --subresource=exec "*) test "$MOCK_DENIED" != "create pods/exec" ;;
    esac ;;
  *" create -f - "*) cat > "$MOCK_MANIFEST" ;;
  *" wait "*) test "${MOCK_FAIL_WAIT:-0}" != 1 ;;
  *" exec -i "*) cat > /dev/null ;;
  *" /busybox/cat "*) printf 'sha256:%064d' 0 ;;
esac
""")
            wget = path / "wget"
            wget.write_text("""#!/bin/sh
test "$4" = https://dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl || exit 1
cp "$MOCK_KUBECTL" "$3"
test "${MOCK_FAIL_DOWNLOAD:-0}" != 1
""")
            checksum = path / "sha256sum"
            checksum.write_text("""#!/bin/sh
if [ "${MOCK_BAD_CHECKSUM:-0}" = 1 ]; then
    exec /usr/bin/sha256sum "$@"
fi
read -r expected file
test "$expected" = 9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c
test -f "$file"
""")
            for file in (mock, wget, checksum):
                file.chmod(0o700)
            sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
            env = os.environ | {
                "PATH": f"{path}:{os.environ['PATH']}",
                "GITHUB_SHA": sha,
                "GITHUB_RUN_ID": "42",
                "GITHUB_RUN_ATTEMPT": "1",
                "REGISTRY_USERNAME": "test-user",
                "REGISTRY_TOKEN": "test-secret",
                "KUBERNETES_SERVICE_HOST": "kubernetes",
                "KUBERNETES_SERVICE_PORT": "443",
                "MOCK_KUBECTL": str(mock),
                "MOCK_LOG": str(path / "calls"),
                "MOCK_MANIFEST": str(path / "manifest"),
                "MOCK_FAIL_WAIT": "1" if fail_wait else "0",
                "MOCK_BAD_CHECKSUM": "1" if bad_checksum else "0",
                "MOCK_FAIL_DOWNLOAD": "1" if fail_download else "0",
                "MOCK_DENIED": denied,
            }
            result = subprocess.run(["sh", str(SCRIPT)], cwd=ROOT, env=env, text=True, capture_output=True)
            if bad_checksum or fail_download:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((path / "calls").exists(), "kubectl must not run after a download failure")
                return
            calls = (path / "calls").read_text()
            if denied:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"permission to {denied} in dev", result.stderr)
                self.assertNotIn("create -f -", calls)
                self.assertFalse((path / "manifest").exists())
                return
            manifest = (path / "manifest").read_text()
            self.assertIn("delete pod clusterguard-build-42-1", calls)
            self.assertNotIn("test-secret", calls + manifest + result.stdout + result.stderr)
            self.assertIn("automountServiceAccountToken: false", manifest)
            memory_limit = re.search(
                r"(?m)^\s+limits:\s*\n\s+cpu: [^\n]+\n\s+memory: ([0-9]+)(Mi|Gi)\s*$",
                manifest,
            )
            self.assertIsNotNone(memory_limit, "build pod must set a container memory limit")
            value, unit = memory_limit.groups()
            self.assertLessEqual(int(value) * (1024 if unit == "Gi" else 1), 2048)
            if fail_wait:
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("/kaniko/executor", calls)
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"--destination=git.int.blackteam.net/blackteam.net/clusterguard:sha-{sha}", calls)
                self.assertIn("--destination=git.int.blackteam.net/blackteam.net/clusterguard:main", calls)
                self.assertIn(f"tags sha-{sha} and main", result.stdout)
                self.assertIn("@sha256:", result.stdout)


if __name__ == "__main__":
    unittest.main()
