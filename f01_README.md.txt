# ansiblevet

Static review of Ansible playbooks and task files without running anything.
It reads YAML with a small built-in reader and points at the things that turn
an automation repository into a liability: shell commands built from template
variables, installers piped into a shell, literal passwords in tasks and vars,
secrets that leak into logs, world-writable files, disabled certificate checks,
unchecked SSH host keys, privileged containers and a few habits that make
playbooks hard to trust.

Standard library only. No Ansible installation, no `ansible-lint` rules to
configure.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `templated-shell` | high | `shell`, `command` or `raw` builds its command line from `{{ ... }}` variables. |
| `pipe-to-shell` | high | Downloads a script and pipes it into `sh`, `bash`, `python` or similar. |
| `plaintext-secret` | high | A secret-named argument, var or `--token=` flag carries a literal value. |
| `secret-without-no-log` | medium | A task handles a templated or lookup secret without `no_log: true`. |
| `world-writable-mode` | medium | `file`, `copy`, `template` (and friends) set a mode like `0777`, `0666` or `o+w`. |
| `validate-certs-disabled` | medium | A module sets `validate_certs: false` / `no`. |
| `host-key-unchecked` | medium | `git` sets `accept_hostkey: yes`, or a shell command sets `StrictHostKeyChecking=no`. |
| `privileged-container` | medium | `docker_container` runs with `privileged: true`. |
| `insecure-http-url` | low | `uri`, `get_url` or `apt_key` points at plain `http://` (localhost exempt). |
| `state-latest` | low | Package modules install `state: latest` instead of a pinned version. |
| `raw-module` | low | Task uses the `raw` module instead of `command` / `shell`. |
| `ignore-errors` | low | Task sets `ignore_errors: true`. |
| `no-changed-when` | low | `shell` / `command` task has no `changed_when`, `creates` or `removes`. |

Values that are vaulted (`!vault`, `$ANSIBLE_VAULT`) or built from a template
or lookup (`{{ ... }}`, `lookup(...)`) are not reported as plaintext secrets.

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m ansiblevet --help
```

## Usage

```console
$ ansiblevet playbooks/
$ ansiblevet site.yml
$ ansiblevet roles/ --format json
$ ansiblevet deploy/ --fail-on medium
$ ansiblevet --list-rules
```

Options:

- `--format text|json` - default `text`.
- `--fail-on low|medium|high|never` - lowest severity that makes the exit code 1 (default `high`).
- `--list-rules` - print every rule id and its severity, then exit.

Exit codes: `0` no finding at or above `--fail-on`, `1` at least one finding,
`2` no readable YAML document (or no file matched).

Directories are walked for `.yml` and `.yaml` files; `.git`, `.venv`, `venv`
and `node_modules` are skipped.

## What gets analysed

- **Playbooks** (a list of plays with `hosts`): play-level `vars` and the
  tasks in `pre_tasks`, `tasks`, `post_tasks` and `handlers`.
- **Task files** (a bare list of tasks, such as `roles/<name>/tasks/main.yml`).
- **Var files** (a mapping with `vars:`), for plaintext secrets.
- Tasks inside `block`, `rescue` and `always` are visited.
- Collection-qualified module names (`ansible.builtin.shell`,
  `community.docker.docker_container`) are read by their last part.
- Documents that look like neither (for example a Kubernetes manifest) are
  ignored.

The YAML reader covers block mappings and sequences, inline lists, quoted and
plain scalars, comments, block scalars (`|` and `>`, including after a tag
such as `!vault`), multi-document files and YAML 1.1 booleans
(`yes`/`no`/`on`/`off`). Anchors, aliases and flow mappings are not expanded.

## Example

`examples/playbook.yml` in this repository:

```console
$ ansiblevet examples --fail-on high
HIGH playbook.yml                 templated-shell
       shell builds its command line from template variables
       tasks / task: Run migration
HIGH playbook.yml                 pipe-to-shell
       shell pipes a downloaded file straight into a shell
       tasks / task: Pull install script
HIGH playbook.yml                 plaintext-secret
       vars sets db_password to a literal value; encrypt it with ansible-vault or use a lookup
       play: Web server setup
MED  playbook.yml                 secret-without-no-log
       task handles a secret value without no_log: true
       tasks / task: Set admin password
MED  playbook.yml                 world-writable-mode
       template sets mode 0666 which lets any user write
       tasks / task: Render config
...
summary: 3 high, 5 medium, 5 low in 2 document(s) from 2 file(s)
```

`examples/clean.yml` produces no findings:

```console
$ ansiblevet examples/clean.yml
ansiblevet: no findings in 1 document(s) from 1 file(s)
```

The text output prints one block per finding; `--format json` returns an
object with `files_scanned`, `documents_scanned`, `summary` (counts by
severity) and `findings` (each with `rule`, `severity`, `message`, `subject`
and `source`).

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

## Limitations

ansiblevet is static and heuristic. It reads plain YAML, so it skips
encrypted vault files, does not evaluate Jinja expressions or `when`
conditions, and cannot tell whether a variable is really a secret. Findings
are clues for review, not a proof of a working exploit.

## License

MIT
