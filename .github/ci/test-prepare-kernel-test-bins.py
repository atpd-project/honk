#!/usr/bin/env python3
"""Exercise VM executable admission without invoking a real compiler."""

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest


PREPARE = Path(__file__).with_name("prepare-kernel-test-bins.sh")
TARGETS = ("honk_core", "ebpf_datapath_test", "honk_ebpf_runtime", "honk_nfqueue", "honk_outbound")
PACKAGES = ("honk-core", "honk-ebpf-runtime", "honk-nfqueue", "honk-outbound")
CARGO_STUB = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
package = args[args.index('-p') + 1]
with open(os.environ['TEST_CALLS'], 'a') as log:
    log.write(json.dumps(args) + '\\n')
if package == os.environ.get('TEST_FAIL'):
    sys.exit(23)
targets = {'honk-core': ['honk_core', 'ebpf_datapath_test'],
           'honk-ebpf-runtime': ['honk_ebpf_runtime'],
           'honk-nfqueue': ['honk_nfqueue'], 'honk-outbound': ['honk_outbound']}
for name in targets[package]:
    mode = os.environ.get('TEST_MODE', '')
    if mode == 'empty' or (mode == 'missing' and name == os.environ['TEST_TARGET']):
        continue
    paths = ["/tmp/VM test's binaries/" + name]
    if mode == 'ambiguous' and name == os.environ['TEST_TARGET']:
        paths.append(paths[0] + '-other')
    for path in paths:
        print(json.dumps({'reason': 'compiler-artifact', 'target': {'name': name},
                          'executable': path}))
"""


class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        scripts = self.root / ".github/ci"
        scripts.mkdir(parents=True)
        self.script = scripts / PREPARE.name
        shutil.copyfile(PREPARE, self.script)
        stub_bin = self.root / "bin"
        stub_bin.mkdir()
        cargo = stub_bin / "cargo"
        cargo.write_text(CARGO_STUB)
        cargo.chmod(0o755)
        self.calls = self.root / "calls.jsonl"
        self.env = dict(os.environ, PATH=f"{stub_bin}:{os.environ['PATH']}",
                        GITHUB_WORKSPACE=str(self.root), TEST_CALLS=str(self.calls))

    def run_prepare(self, **overrides):
        return subprocess.run(["bash", str(self.script)], env=self.env | overrides,
                              capture_output=True, text=True, timeout=10)

    def test_unique_executables_and_shell_quoting(self):
        result = self.run_prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = (self.root / "target/kernel-test-bins.env").read_text().splitlines()
        expected_keys = ("HONK_CORE_TEST_BIN", "HONK_DATAPATH_TEST_BIN",
                         "HONK_EBPF_RUNTIME_TEST_BIN",
                         "HONK_NFQUEUE_TEST_BIN", "HONK_OUTBOUND_TEST_BIN")
        self.assertEqual(len(lines), 5)
        for line, key, target in zip(lines, expected_keys, TARGETS):
            name, value = line.split("=", 1)
            self.assertEqual(name, key)
            self.assertEqual(shlex.split(value), [f"/tmp/VM test's binaries/{target}"])
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertEqual(calls, [
            ["test", "-p", "honk-core", "--features", "ebpf,native-api", "--lib",
             "--test", "ebpf_datapath_test", "--no-run", "--message-format=json-render-diagnostics"],
            ["test", "-p", "honk-ebpf-runtime", "--features", "ebpf,native-api", "--lib",
             "--no-run", "--message-format=json-render-diagnostics"],
            ["test", "-p", "honk-nfqueue", "--lib", "--no-run", "--message-format=json-render-diagnostics"],
            ["test", "-p", "honk-outbound", "--lib", "--no-run", "--message-format=json-render-diagnostics"],
        ])

    def test_each_cargo_failure_stops_preparation(self):
        for index, package in enumerate(PACKAGES):
            with self.subTest(package=package):
                self.calls.unlink(missing_ok=True)
                result = self.run_prepare(TEST_FAIL=package)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(len(self.calls.read_text().splitlines()), index + 1)

    def test_empty_or_invalid_executable_selection_fails(self):
        for mode in ("empty", "missing", "ambiguous"):
            for target in TARGETS:
                with self.subTest(mode=mode, target=target):
                    result = self.run_prepare(TEST_MODE=mode, TEST_TARGET=target)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("missing or ambiguous test executable", result.stderr)


if __name__ == "__main__":
    unittest.main()
