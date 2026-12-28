import contextlib
import io
import json
import os
import tempfile
import unittest

from ansiblevet.cli import main
from ansiblevet.rules import RULE_IDS

PLAYBOOK = """---
- name: web
  hosts: web
  tasks:
    - name: install
      apt:
        name: nginx
        state: latest
    - name: run
      ignore_errors: yes
      command: /usr/bin/true
    - name: list
      shell: ls /srv
      changed_when: false
"""


def run_cli(args):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, text):
        path = os.path.join(self.tmp.name, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_text_output(self):
        self.write("site.yml", PLAYBOOK)
        code, out, _ = run_cli([self.tmp.name])
        self.assertEqual(code, 0)  # only low findings
        self.assertIn("summary: 0 high, 0 medium, 3 low", out)
        self.assertIn("state-latest", out)

    def test_fail_on_low(self):
        self.write("site.yml", PLAYBOOK)
        code, _, _ = run_cli([self.tmp.name, "--fail-on", "low"])
        self.assertEqual(code, 1)

    def test_clean_playbook_exit_zero(self):
        self.write("clean.yml", "---\n- name: ok\n  hosts: all\n  tasks:\n    - name: a\n      apt:\n        name: nginx\n        state: present\n")
        code, out, _ = run_cli([self.tmp.name])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_json_output(self):
        self.write("site.yml", PLAYBOOK)
        code, out, _ = run_cli([self.tmp.name, "--format", "json", "--fail-on", "never"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["files_scanned"], 1)
        self.assertEqual(data["summary"]["low"], 3)
        self.assertEqual(data["findings"][0]["source"], "site.yml")

    def test_list_rules(self):
        code, out, _ = run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        lines = [line for line in out.splitlines() if line.strip()]
        self.assertEqual(len(lines), len(RULE_IDS))

    def test_missing_target(self):
        code, _, err = run_cli([os.path.join(self.tmp.name, "nope.yml")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_bad_yaml_is_reported_and_skipped(self):
        self.write("bad.yml", "a:\n\tb: 1\n")
        code, _, err = run_cli([self.tmp.name])
        self.assertEqual(code, 2)
        self.assertIn("tab indentation", err)

    def test_default_target_is_current_directory(self):
        self.write("site.yml", PLAYBOOK)
        cwd = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, cwd)
        code, out, _ = run_cli([])
        self.assertEqual(code, 0)
        self.assertIn("summary:", out)


if __name__ == "__main__":
    unittest.main()
