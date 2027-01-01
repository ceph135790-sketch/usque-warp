"""Run the APK workflow scripts with a fake compiler; never build or sign an APK."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASH = (
    str(Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/bin/bash.exe")
    if os.name == "nt"
    else shutil.which("bash")
)
WORKFLOWS = {
    "build.yml": {
        "step": "Build Redmi 2 ARM64 CI validation APK only",
        "snapshots": ("arm64-v8a",),
        "symbols": {"arm64-v8a": {"app.android-arm64.symbols"}},
        "fail_call": 1,
    },
    "release.yml": {
        "step": "Build signed split and universal APKs",
        "snapshots": ("split", "universal"),
        "symbols": {
            "split": {
                "app.android-arm.symbols",
                "app.android-arm64.symbols",
                "app.android-x64.symbols",
            },
            "universal": {
                "app.android-arm.symbols",
                "app.android-arm64.symbols",
                "app.android-x64.symbols",
            },
        },
        "fail_call": 2,
    },
}
COMPILER = r"""
fixture_calls=0
flutter() {
  fixture_calls=$((fixture_calls + 1))
  local output=''
  local targets='android-arm android-arm64 android-x64'
  for argument in "$@"; do
    case "$argument" in
      --split-debug-info=*) output="$(printf '%s' "$argument" | sed 's/^[^=]*=//')" ;;
    esac
  done
  case " $* " in
    *"--target-platform android-arm64"*) targets='android-arm64' ;;
  esac
  test -n "$output" || return 91
  printf '%s\n' "$output" >> "$RUNNER_TEMP/compiler-inputs.txt"
  mkdir -p "$output"
  if [ "$FIXTURE_MODE" != missing ]; then
    for abi in $targets; do
      printf 'build-%s' "$fixture_calls" > "$output/app.$abi.symbols"
    done
  fi
  printf 'inert private material' > "$output/never-copy.keystore"
  if [ "$fixture_calls" -eq "$FIXTURE_FAIL_CALL" ]; then
    return 17
  fi
}
"""


def workflow_script(filename: str) -> str:
    workflow = (ROOT / ".github/workflows" / filename).read_text(encoding="utf-8")
    step = WORKFLOWS[filename]["step"]
    block = workflow.split(f"      - name: {step}\n", 1)[1].split("\n      - name:", 1)[0]
    return textwrap.dedent(block.split("        run: |\n", 1)[1])


def symbols_in(directory: Path) -> set[str]:
    return {path.name for path in directory.iterdir() if path.is_file()}


@unittest.skipUnless(BASH and Path(BASH).is_file(), "native bash required for workflow fixtures")
class AndroidSymbolReuseTests(unittest.TestCase):
    def run_workflow(self, filename: str, mode: str = "success", fail_call: int = 0):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        result = subprocess.run(  # noqa: S603 - Fixed local Bash with fake Flutter, no key or SDK access.
            [
                BASH,
                "--noprofile",
                "--norc",
                "-c",
                COMPILER + workflow_script(filename),
            ],
            cwd=root,
            env={
                **os.environ,
                "RUNNER_TEMP": root.as_posix(),
                "FIXTURE_MODE": mode,
                "FIXTURE_FAIL_CALL": str(fail_call),
            },
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return root, result

    def test_only_matching_symbol_snapshots_are_preserved(self):
        for filename, config in WORKFLOWS.items():
            with self.subTest(workflow=filename):
                root, result = self.run_workflow(filename)
                self.assertEqual(result.returncode, 0, result.stderr)
                inputs = (root / "compiler-inputs.txt").read_text().splitlines()
                self.assertEqual(len(inputs), len(config["snapshots"]))
                if len(inputs) == 2:
                    self.assertEqual(inputs[0], inputs[1])
                for number, kind in enumerate(config["snapshots"], start=1):
                    snapshot = root / "flutter-symbols-android" / kind
                    self.assertEqual(symbols_in(snapshot), config["symbols"][kind])
                    for name in config["symbols"][kind]:
                        self.assertEqual((snapshot / name).read_text(), f"build-{number}")

    def test_missing_symbols_stop_before_a_snapshot_is_copied(self):
        for filename, config in WORKFLOWS.items():
            with self.subTest(workflow=filename):
                root, result = self.run_workflow(filename, "missing")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(len((root / "compiler-inputs.txt").read_text().splitlines()), 1)
                first_snapshot = root / "flutter-symbols-android" / config["snapshots"][0]
                self.assertEqual(symbols_in(first_snapshot), set())

    def test_failed_build_cannot_publish_a_partial_symbol_snapshot(self):
        for filename, config in WORKFLOWS.items():
            with self.subTest(workflow=filename):
                root, result = self.run_workflow(filename, fail_call=config["fail_call"])
                self.assertEqual(result.returncode, 17, result.stderr)
                snapshots = config["snapshots"]
                for number, kind in enumerate(snapshots[:-1], start=1):
                    snapshot = root / "flutter-symbols-android" / kind
                    self.assertEqual(symbols_in(snapshot), config["symbols"][kind])
                    for name in config["symbols"][kind]:
                        self.assertEqual((snapshot / name).read_text(), f"build-{number}")
                failed_snapshot = root / "flutter-symbols-android" / snapshots[-1]
                self.assertEqual(symbols_in(failed_snapshot), set())


if __name__ == "__main__":
    unittest.main()
