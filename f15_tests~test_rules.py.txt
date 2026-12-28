import unittest

from ansiblevet.rules import analyse_document, sort_findings
from ansiblevet.yamlmini import parse_yaml


def rules_of(text):
    findings = []
    for document in parse_yaml(text):
        findings.extend(analyse_document(document))
    return sort_findings(findings)


def rule_ids(text):
    return [f.rule for f in rules_of(text)]


def play(*tasks, vars_block=""):
    body = "---\n- name: test\n  hosts: all\n"
    if vars_block:
        body += vars_block
    body += "  tasks:\n"
    for task in tasks:
        body += task
    return body


class TemplatedShellTest(unittest.TestCase):
    def test_shell_with_template_variable(self):
        text = play("    - name: migrate\n      shell: ./manage.py {{ cmd }}\n      changed_when: false\n")
        self.assertIn("templated-shell", rule_ids(text))

    def test_command_with_template_variable(self):
        text = play("    - name: run\n      command: echo {{ item }}\n      changed_when: false\n")
        self.assertIn("templated-shell", rule_ids(text))

    def test_literal_shell_is_clean(self):
        text = play("    - name: list\n      shell: ls -la /srv\n      changed_when: false\n")
        self.assertNotIn("templated-shell", rule_ids(text))

    def test_collection_prefix_is_stripped(self):
        text = play(
            "    - name: run\n      ansible.builtin.shell: echo {{ name }}\n      changed_when: false\n"
        )
        self.assertIn("templated-shell", rule_ids(text))

    def test_task_name_with_template_is_not_flagged(self):
        text = play("    - name: Install {{ pkg }}\n      apt: {name: nginx, state: present}\n")
        self.assertNotIn("templated-shell", rule_ids(text))


class PipeToShellTest(unittest.TestCase):
    def test_curl_pipe_bash(self):
        text = play("    - name: install\n      shell: curl -fsSL https://x.example/i.sh | bash\n      changed_when: false\n")
        self.assertIn("pipe-to-shell", rule_ids(text))

    def test_wget_pipe_sh(self):
        text = play("    - name: install\n      shell: wget -qO- https://x.example/i.sh | sh\n      changed_when: false\n")
        self.assertIn("pipe-to-shell", rule_ids(text))

    def test_command_substitution(self):
        text = play('    - name: install\n      shell: sh -c "$(curl -fsSL https://x.example/i.sh)"\n      changed_when: false\n')
        self.assertIn("pipe-to-shell", rule_ids(text))

    def test_download_without_pipe(self):
        text = play("    - name: download\n      shell: curl -o /tmp/i.sh https://x.example/i.sh\n      changed_when: false\n")
        self.assertNotIn("pipe-to-shell", rule_ids(text))


class SecretTest(unittest.TestCase):
    def test_plaintext_password_argument(self):
        text = play("    - name: user\n      user:\n        name: app\n        password: hunter2\n")
        self.assertIn("plaintext-secret", rule_ids(text))

    def test_templated_password_is_not_plaintext(self):
        text = play("    - name: user\n      user:\n        name: app\n        password: \"{{ vault_pw }}\"\n        no_log: true\n")
        self.assertNotIn("plaintext-secret", rule_ids(text))

    def test_templated_password_needs_no_log(self):
        text = play("    - name: user\n      user:\n        name: app\n        password: \"{{ vault_pw }}\"\n")
        self.assertIn("secret-without-no-log", rule_ids(text))

    def test_no_log_silences_templated_secret(self):
        text = play(
            "    - name: user\n      user:\n        name: app\n        password: \"{{ vault_pw }}\"\n      no_log: true\n"
        )
        self.assertNotIn("secret-without-no-log", rule_ids(text))

    def test_plaintext_secret_still_reported_with_no_log(self):
        text = play("    - name: user\n      user:\n        name: app\n        password: hunter2\n      no_log: true\n")
        self.assertIn("plaintext-secret", rule_ids(text))

    def test_plaintext_play_var(self):
        text = play(vars_block="  vars:\n    api_token: abc123\n")
        self.assertIn("plaintext-secret", rule_ids(text))

    def test_vaulted_play_var(self):
        text = play(vars_block="  vars:\n    api_token: \"{{ vault_token }}\"\n")
        self.assertNotIn("plaintext-secret", rule_ids(text))

    def test_ansible_vault_block_scalar(self):
        text = play(
            vars_block=(
                "  vars:\n"
                "    api_token: !vault |\n"
                "      $ANSIBLE_VAULT;1.1;AES256\n"
                "      6234333431\n"
            )
        )
        self.assertNotIn("plaintext-secret", rule_ids(text))

    def test_lookup_counts_as_templated(self):
        text = play("    - name: user\n      user:\n        name: app\n        password: \"{{ lookup('env', 'APP_PW') }}\"\n")
        self.assertIn("secret-without-no-log", rule_ids(text))
        self.assertNotIn("plaintext-secret", rule_ids(text))

    def test_secret_flag_on_command_line(self):
        text = play("    - name: login\n      command: tool login --token=abc123\n      changed_when: false\n")
        self.assertIn("plaintext-secret", rule_ids(text))

    def test_empty_secret_value_is_ignored(self):
        text = play("    - name: user\n      user:\n        name: app\n        password: \"\"\n")
        self.assertNotIn("plaintext-secret", rule_ids(text))

    def test_role_vars_file(self):
        findings = analyse_document({"vars": {"db_password": "plain"}})
        self.assertEqual([f.rule for f in findings], ["plaintext-secret"])


class FileModeTest(unittest.TestCase):
    def test_mode_0777(self):
        text = play("    - name: dir\n      file:\n        path: /srv\n        state: directory\n        mode: \"0777\"\n")
        self.assertIn("world-writable-mode", rule_ids(text))

    def test_mode_0666(self):
        text = play("    - name: conf\n      copy:\n        src: a\n        dest: /etc/a\n        mode: 0666\n")
        self.assertIn("world-writable-mode", rule_ids(text))

    def test_mode_0644_is_clean(self):
        text = play("    - name: conf\n      copy:\n        src: a\n        dest: /etc/a\n        mode: 0644\n")
        self.assertNotIn("world-writable-mode", rule_ids(text))

    def test_mode_0755_is_clean(self):
        text = play("    - name: bin\n      file:\n        path: /usr/local/bin/a\n        mode: \"0755\"\n")
        self.assertNotIn("world-writable-mode", rule_ids(text))

    def test_symbolic_world_write(self):
        text = play("    - name: conf\n      template:\n        src: a\n        dest: /etc/a\n        mode: \"o+w\"\n")
        self.assertIn("world-writable-mode", rule_ids(text))

    def test_templated_mode_is_skipped(self):
        text = play("    - name: conf\n      copy:\n        src: a\n        dest: /etc/a\n        mode: \"{{ file_mode }}\"\n")
        self.assertNotIn("world-writable-mode", rule_ids(text))


class TransportTest(unittest.TestCase):
    def test_validate_certs_false(self):
        text = play("    - name: fetch\n      uri:\n        url: https://x.example\n        validate_certs: no\n")
        self.assertIn("validate-certs-disabled", rule_ids(text))

    def test_validate_certs_true(self):
        text = play("    - name: fetch\n      uri:\n        url: https://x.example\n        validate_certs: yes\n")
        self.assertNotIn("validate-certs-disabled", rule_ids(text))

    def test_git_accept_hostkey(self):
        text = play("    - name: clone\n      git:\n        repo: https://x.example/r.git\n        dest: /srv/r\n        accept_hostkey: yes\n")
        self.assertIn("host-key-unchecked", rule_ids(text))

    def test_shell_strict_host_checking_no(self):
        text = play(
            "    - name: push\n      shell: scp -o StrictHostKeyChecking=no a b\n      changed_when: false\n"
        )
        self.assertIn("host-key-unchecked", rule_ids(text))

    def test_http_url(self):
        text = play("    - name: fetch\n      get_url:\n        url: http://x.example/a.tgz\n        dest: /tmp/a.tgz\n")
        self.assertIn("insecure-http-url", rule_ids(text))

    def test_https_url(self):
        text = play("    - name: fetch\n      get_url:\n        url: https://x.example/a.tgz\n        dest: /tmp/a.tgz\n")
        self.assertNotIn("insecure-http-url", rule_ids(text))

    def test_http_localhost_is_allowed(self):
        text = play("    - name: fetch\n      uri:\n        url: http://localhost:8080/health\n")
        self.assertNotIn("insecure-http-url", rule_ids(text))


class MiscRulesTest(unittest.TestCase):
    def test_state_latest(self):
        text = play("    - name: install\n      apt:\n        name: nginx\n        state: latest\n")
        self.assertIn("state-latest", rule_ids(text))

    def test_state_present(self):
        text = play("    - name: install\n      apt:\n        name: nginx\n        state: present\n")
        self.assertNotIn("state-latest", rule_ids(text))

    def test_raw_module(self):
        text = play("    - name: probe\n      raw: uname -r\n")
        self.assertIn("raw-module", rule_ids(text))

    def test_ignore_errors(self):
        text = play("    - name: install\n      apt:\n        name: nginx\n      ignore_errors: yes\n")
        self.assertIn("ignore-errors", rule_ids(text))

    def test_privileged_container(self):
        text = play(
            "    - name: run\n      community.docker.docker_container:\n        image: alpine\n        privileged: true\n"
        )
        self.assertIn("privileged-container", rule_ids(text))

    def test_no_changed_when(self):
        text = play("    - name: run\n      command: /usr/bin/true\n")
        self.assertIn("no-changed-when", rule_ids(text))

    def test_changed_when_present(self):
        text = play("    - name: run\n      command: /usr/bin/true\n      changed_when: false\n")
        self.assertNotIn("no-changed-when", rule_ids(text))

    def test_creates_guards_changed_when(self):
        text = play("    - name: run\n      command: /usr/bin/true\n      args:\n        creates: /tmp/done\n")
        self.assertNotIn("no-changed-when", rule_ids(text))

    def test_free_form_args_override(self):
        text = play("    - name: run\n      command: /usr/bin/true\n      args:\n        creates: /tmp/done\n")
        ids = rule_ids(text)
        self.assertNotIn("templated-shell", ids)


class StructureTest(unittest.TestCase):
    def test_block_rescue_tasks_are_analysed(self):
        text = play(
            "    - name: guarded\n      block:\n"
            "        - name: install\n          apt:\n            name: nginx\n            state: latest\n"
            "      rescue:\n"
            "        - name: probe\n          raw: uname -r\n"
        )
        ids = rule_ids(text)
        self.assertIn("state-latest", ids)
        self.assertIn("raw-module", ids)

    def test_task_list_document(self):
        text = "---\n- name: install\n  apt:\n    name: nginx\n    state: latest\n"
        self.assertIn("state-latest", rule_ids(text))

    def test_non_ansible_document_is_ignored(self):
        text = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\ndata:\n  a: b\n"
        self.assertEqual(rule_ids(text), [])

    def test_action_string_form(self):
        text = play("    - name: run\n      action: shell echo {{ x }}\n      changed_when: false\n")
        self.assertIn("templated-shell", rule_ids(text))

    def test_action_dict_form(self):
        text = play("    - name: run\n      action:\n        module: shell\n        cmd: echo {{ x }}\n      changed_when: false\n")
        self.assertIn("templated-shell", rule_ids(text))


if __name__ == "__main__":
    unittest.main()
