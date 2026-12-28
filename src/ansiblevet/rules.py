"""Rules for ansiblevet: security and hygiene checks for Ansible content."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Optional, Tuple

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "templated-shell": "high",
    "pipe-to-shell": "high",
    "plaintext-secret": "high",
    "secret-without-no-log": "medium",
    "world-writable-mode": "medium",
    "validate-certs-disabled": "medium",
    "host-key-unchecked": "medium",
    "privileged-container": "medium",
    "insecure-http-url": "low",
    "state-latest": "low",
    "raw-module": "low",
    "ignore-errors": "low",
    "no-changed-when": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

# Keys in a task that configure the task itself rather than call a module.
TASK_KEYWORDS = {
    "name",
    "when",
    "vars",
    "register",
    "become",
    "become_user",
    "become_method",
    "become_flags",
    "become_exe",
    "tags",
    "notify",
    "listen",
    "loop",
    "loop_control",
    "loop_var",
    "until",
    "retries",
    "delay",
    "ignore_errors",
    "ignore_unreachable",
    "changed_when",
    "failed_when",
    "no_log",
    "delegate_to",
    "delegate_facts",
    "environment",
    "run_once",
    "connection",
    "remote_user",
    "args",
    "check_mode",
    "diff",
    "any_errors_fatal",
    "block",
    "rescue",
    "always",
    "async",
    "poll",
    "throttle",
    "timeout",
    "collections",
    "module_defaults",
    "debugger",
    "vars_files",
    "local_action",
    "action",
    "port",
}

SHELL_MODULES = {"shell", "command", "raw"}
PACKAGE_MODULES = {"apt", "yum", "dnf", "package", "pip", "gem", "npm", "homebrew", "apk", "zypper"}

SECRET_KEY = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|credential|auth[_-]?key|signing[_-]?key)",
    re.IGNORECASE,
)

TEMPLATE = re.compile(r"\{\{|\{%")
LOOKUP = re.compile(r"\b(lookup|query|q)\s*\(")
PIPE_TO_SHELL = re.compile(
    r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(env\s+)?(sh|bash|zsh|dash|ksh|python[0-9.]*|perl|ruby)\b"
)
COMMAND_SUBST = re.compile(r"\b(sh|bash)\s+-c\s+[\"'].*\$\(")
STRICT_HOST_CHECK = re.compile(r"StrictHostKeyChecking\s*=\s*no", re.IGNORECASE)
WORLD_WRITE_SYMBOLIC = re.compile(r"(^|[,=])\s*(o|a)\s*[+=][rwxXst]*w|(^|[,=])\s*(o|a)\s*=\s*[rwxXst]*w")
SECRET_FLAG = re.compile(r"(^|\s)--?((api|access|secret|auth)[-_]?key|token|password)=", re.IGNORECASE)

TRUE_STRINGS = {"true", "yes", "on", "1"}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int = 0
    subject: str = ""
    source: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
            "source": self.source,
        }


def _finding(rule: str, message: str, subject: str) -> Finding:
    return Finding(rule=rule, severity=RULE_SEVERITY[rule], message=message, subject=subject)


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def is_true(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, str):
        return value.strip().lower() in TRUE_STRINGS
    return False


def is_false(value: Any) -> bool:
    if value is False:
        return True
    if isinstance(value, str):
        return value.strip().lower() in {"false", "no", "off", "0"}
    return False


def is_secret_key(name: str) -> bool:
    return bool(SECRET_KEY.search(name))


def is_vaulted_or_templated(value: str) -> bool:
    return (
        bool(TEMPLATE.search(value))
        or bool(LOOKUP.search(value))
        or "$ANSIBLE_VAULT" in value
    )


def module_name(key: str) -> str:
    """Strip a collection prefix: ansible.builtin.shell -> shell."""
    return key.split(".")[-1]


def normalise_task(task: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    """Return (module name, args) for the first module call in a task."""
    for key, value in task.items():
        if key in TASK_KEYWORDS:
            continue
        module = module_name(key)
        if isinstance(value, dict):
            args = dict(value)
        elif value is None:
            args = {}
        else:
            args = {"_raw": value}
        if "args" in task:
            args.update(_dict(task.get("args")))
        return module, args
    if "action" in task:
        action = task.get("action")
        if isinstance(action, dict):
            module = module_name(_str(action.get("module")))
            args = {k: v for k, v in action.items() if k != "module"}
            if "args" in task:
                args.update(_dict(task.get("args")))
            return module, args
        if isinstance(action, str) and action.strip():
            parts = action.strip().split(None, 1)
            return module_name(parts[0]), {"_raw": parts[1].strip() if len(parts) > 1 else ""}
    return "", {}


def iter_tasks(section: Any) -> Iterator[Dict[str, Any]]:
    """Yield every task in a task list, descending into block/rescue/always."""
    for item in _list(section):
        if not isinstance(item, dict):
            continue
        for block_key in ("block", "rescue", "always"):
            if block_key in item:
                yield from iter_tasks(item.get(block_key))
        yield item


def _is_world_writable(mode: Any) -> bool:
    if isinstance(mode, bool) or mode is None:
        return False
    text = str(mode).strip().strip('"').strip("'")
    if not text or TEMPLATE.search(text):
        return False
    if text.isdigit():
        digits = text.zfill(4)[-4:]
        last = int(digits[3]) if digits[3].isdigit() else None
        return last in (2, 3, 6, 7)
    return bool(WORLD_WRITE_SYMBOLIC.search(text))


def _shell_text(args: Dict[str, Any]) -> str:
    raw = args.get("_raw")
    if isinstance(raw, str):
        return raw
    for key in ("cmd", "free_form", "_raw"):
        value = args.get(key)
        if isinstance(value, str):
            return value
    return ""


def _analyse_args(module: str, args: Dict[str, Any], subject: str) -> Tuple[List[Finding], bool]:
    findings: List[Finding] = []
    secret_templated = False

    for key, value in args.items():
        if key == "_raw" or not isinstance(key, str):
            continue
        if not is_secret_key(key):
            continue
        if isinstance(value, str):
            text = value.strip()
            if not text:
                continue
            if is_vaulted_or_templated(text):
                secret_templated = True
            elif not is_false(value):
                findings.append(
                    _finding(
                        "plaintext-secret",
                        f"{module} sets {key} to a literal value; use a vault value, "
                        f"a lookup or an environment reference",
                        subject,
                    )
                )

    text = _shell_text(args)
    if text:
        if TEMPLATE.search(text):
            findings.append(
                _finding(
                    "templated-shell",
                    f"{module} builds its command line from template variables",
                    subject,
                )
            )
        if PIPE_TO_SHELL.search(text) or COMMAND_SUBST.search(text):
            findings.append(
                _finding(
                    "pipe-to-shell",
                    f"{module} pipes a downloaded file straight into a shell",
                    subject,
                )
            )
        if STRICT_HOST_CHECK.search(text):
            findings.append(
                _finding(
                    "host-key-unchecked",
                    f"{module} disables SSH host key checking (StrictHostKeyChecking=no)",
                    subject,
                )
            )
        if SECRET_FLAG.search(text):
            findings.append(
                _finding(
                    "plaintext-secret",
                    f"{module} passes a credential on the command line",
                    subject,
                )
            )

    if module == "raw":
        findings.append(
            _finding("raw-module", "task uses the raw module instead of command/shell", subject)
        )

    if module in ("uri", "get_url", "apt_key", "yum_repository"):
        urls = [args.get("url"), args.get("repo"), args.get("keyserver")]
        for value in urls:
            if isinstance(value, str) and value.strip().lower().startswith("http://"):
                host = value.split("//", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
                if host not in ("localhost", "127.0.0.1", "::1"):
                    findings.append(
                        _finding("insecure-http-url", f"{module} uses plain http: {value.strip()}", subject)
                    )
                    break

    if is_false(args.get("validate_certs")):
        findings.append(
            _finding("validate-certs-disabled", f"{module} sets validate_certs to false", subject)
        )

    if module == "git" and is_true(args.get("accept_hostkey")):
        findings.append(
            _finding("host-key-unchecked", "git module sets accept_hostkey: yes", subject)
        )

    if module.endswith("docker_container") and is_true(args.get("privileged")):
        findings.append(
            _finding("privileged-container", "docker_container runs with privileged: true", subject)
        )

    if "mode" in args and module in ("file", "copy", "template", "assemble", "lineinfile", "blockinfile"):
        if _is_world_writable(args.get("mode")):
            findings.append(
                _finding(
                    "world-writable-mode",
                    f"{module} sets mode {args.get('mode')} which lets any user write",
                    subject,
                )
            )

    if module in PACKAGE_MODULES and str(args.get("state", "")).lower() == "latest":
        findings.append(
            _finding("state-latest", f"{module} installs state: latest; pin a version instead", subject)
        )

    return findings, secret_templated


def analyse_task(task: Dict[str, Any], section: str = "") -> List[Finding]:
    name = _str(task.get("name")) or "(unnamed task)"
    subject = f"{section + ' / ' if section else ''}task: {name}"
    module, args = normalise_task(task)
    findings: List[Finding] = []
    secret_templated = False
    if module:
        findings, secret_templated = _analyse_args(module, args, subject)

    if "vars" in task:
        for key, value in _dict(task.get("vars")).items():
            if not is_secret_key(str(key)) or not isinstance(value, str) or not value.strip():
                continue
            if not is_vaulted_or_templated(value):
                findings.append(
                    _finding(
                        "plaintext-secret",
                        f"task vars sets {key} to a literal value",
                        subject,
                    )
                )

    no_log = is_true(task.get("no_log"))
    if no_log:
        secret_templated = False

    if secret_templated and not no_log:
        findings.append(
            _finding(
                "secret-without-no-log",
                "task handles a secret value without no_log: true",
                subject,
            )
        )

    if is_true(task.get("ignore_errors")):
        findings.append(
            _finding("ignore-errors", "task sets ignore_errors: true", subject)
        )

    if module in ("shell", "command"):
        has_guard = "changed_when" in task or "creates" in args or "removes" in args
        if not has_guard:
            findings.append(
                _finding(
                    "no-changed-when",
                    f"{module} task has no changed_when, creates or removes",
                    subject,
                )
            )

    return findings


def analyse_vars(variables: Any, subject: str) -> List[Finding]:
    findings: List[Finding] = []
    for key, value in _dict(variables).items():
        if not is_secret_key(str(key)):
            continue
        if isinstance(value, str) and value.strip() and not is_vaulted_or_templated(value):
            findings.append(
                _finding(
                    "plaintext-secret",
                    f"vars sets {key} to a literal value; encrypt it with ansible-vault or use a lookup",
                    subject,
                )
            )
    return findings


def analyse_play(play: Dict[str, Any]) -> List[Finding]:
    name = _str(play.get("name"))
    hosts = play.get("hosts")
    label = name or (f"hosts: {hosts}" if isinstance(hosts, str) else "play")
    subject = f"play: {label}"
    findings: List[Finding] = []
    if "vars" in play:
        findings.extend(analyse_vars(play.get("vars"), subject))
    if "vars_files" in play:
        pass
    for section in ("pre_tasks", "tasks", "post_tasks", "handlers"):
        for task in iter_tasks(play.get(section)):
            findings.extend(analyse_task(task, section))
    return findings


def analyse_document(document: Any) -> List[Finding]:
    """Analyse one parsed YAML document: a play, a task list or a role vars file."""
    findings: List[Finding] = []
    if isinstance(document, dict):
        if any(key in document for key in ("hosts", "tasks", "pre_tasks", "post_tasks", "handlers")):
            if "hosts" in document or "import_playbook" in document or "tasks" not in document:
                return analyse_play(document)
            # a role task/main.yml style mapping with tasks (roles use a bare list, so this is rare)
            for task in iter_tasks(document.get("tasks")):
                findings.extend(analyse_task(task))
            if "vars" in document:
                findings.extend(analyse_vars(document.get("vars"), "vars"))
            return findings
        if "vars" in document:
            findings.extend(analyse_vars(document.get("vars"), "vars"))
        return findings
    if isinstance(document, list):
        if any(isinstance(item, dict) and "hosts" in item for item in document):
            for play in document:
                if isinstance(play, dict):
                    findings.extend(analyse_play(play))
            return findings
        for task in iter_tasks(document):
            findings.extend(analyse_task(task))
    return findings


def sort_findings(findings: List[Finding]) -> List[Finding]:
    order = {rule: index for index, rule in enumerate(RULE_IDS)}
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), order.get(f.rule, 999), f.source, f.subject),
    )
