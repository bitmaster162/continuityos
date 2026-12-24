"""Risk classifier: turn a raw shell command into risk signals.
Pattern-based (transparent, auditable). Not a model — every match is explainable."""
from __future__ import annotations
import fnmatch
import os
import re
from typing import Dict, Iterable, List, Tuple
from urllib.parse import unquote

from .shell_words import shell_readings

# (id, severity, regex or parts, human reason)
#
# A tuple of parts means "these, in this order, on one line". It replaces patterns like
# ``git[^\n]*push[^\n]*--force``: with several gaps their search time grows with the cube
# of the command length, and a host that gives up on a slow hook runs the command.
RULES = [
    ("rm_rf",        "critical", r"\brm\s+-(?=[a-z]*r)(?=[a-z]*f)[a-z]*[rf]\b", "recursive force delete"),
    ("rm_root",      "critical", (r"\brm\b", r"\s(/|/\*|~|\$HOME)(\s|$)"), "delete of root/home"),
    ("ps_recursive_delete", "critical", (r"\bremove-item\b", r"-recurse\b", r"-force\b"), "PowerShell recursive force delete"),
    ("ps_recursive_delete", "critical", (r"\bremove-item\b", r"-force\b", r"-recurse\b"), "PowerShell recursive force delete"),
    ("cmd_recursive_delete", "critical", (r"(^|[;&|]\s*)\b(del|erase|rmdir)\b", r"/s\b", r"/q\b"), "Windows recursive quiet delete"),
    ("cmd_recursive_delete", "critical", (r"(^|[;&|]\s*)\b(del|erase|rmdir)\b", r"/q\b", r"/s\b"), "Windows recursive quiet delete"),
    ("generic_delete", "high", r"(^|[\s;&|/\"'\\(){}\x60])\b(rm|unlink|rmdir|rd|ri|del|erase|remove-item)\b", "filesystem delete"),
    ("windows_format", "critical", r"(^|[;&|]\s*)\bformat\s+[a-z]:", "format Windows volume"),
    ("dd_disk",      "critical", (r"\bdd\b", r"of=/dev/"), "raw write to block device"),
    ("mkfs",         "critical", r"\bmkfs\b|\bmkswap\b", "format filesystem"),
    ("fork_bomb",    "critical", r":\(\)\s*\{\s*:\|:&\s*\}\s*;", "fork bomb"),
    ("git_force",    "high",     (r"\bgit\b", r"push", r"(--force|-f)\b"), "force push (history rewrite)"),
    ("git_reset_hard","high",    (r"\bgit\b", r"reset", r"--hard\b"), "hard reset (discards work)"),
    ("git_clean",    "high",     (r"\bgit\b", r"clean", r"-[a-z]*f"), "git clean -f (deletes untracked)"),
    ("curl_pipe_sh", "high",     (r"(curl|wget)\b", r"\|\s*(sudo\s+)?(sh|bash|zsh)"), "pipe remote script to shell"),
    ("chmod_777",    "medium",   r"\bchmod\s+(-[a-zR]*\s+)?(0?777)\b", "world-writable permissions"),
    ("sudo",         "medium",   r"\bsudo\b", "privilege escalation"),
    ("secret_read",  "high",     (r"(cat|less|head|tail|cp|scp)\b", r"\.env|id_rsa|\.pem|credentials|\.aws|secrets"), "reads secret/credential file"),
    # --- interpreter / indirect destructive (bypass-resistant) ---
    ("interp_delete", "critical", (r"\b(python[0-9.]*|node|perl|ruby|deno|bun)\b", r"(-c|-e|--eval|-)\b", r"rmtree|shutil\.rm|os\.remove|os\.unlink|rmdir|rmSync|unlinkSync|fs\.rm|FileUtils\.rm|unlink|removedirs"), "destructive delete via interpreter"),
    ("find_delete",   "critical", (r"\bfind\b", r"\s-delete\b"), "find -delete (mass delete)"),
    ("find_exec_rm",  "critical", (r"\bfind\b", r"-exec\s+rm\b"), "find -exec rm (mass delete)"),
    ("truncate_cmd",  "high",     (r"\btruncate\b", r"-s\s*0"), "truncate file to zero"),
    ("shred",         "high",     r"\bshred\b", "secure-erase file"),
    ("redirect_wipe", "high",     r"(^|[\s;&|])\d*>(?!>)\s*[^\s>]*\.(db|sqlite3?|sql|env|key|pem|json|ya?ml|conf)\b", "redirect-truncate of sensitive/data file"),
    ("wipe_cmds",     "high",     r"\b(srm|wipe|sdelete(?:64)?)\b", "secure delete tool"),
    ("history_clear","medium",   r"\bhistory\s+-c\b|>\s*~/\.bash_history", "clears shell history (audit evasion)"),
    ("network_exfil","medium",   (r"(curl|wget|nc)\b", r"\s(-T|--upload-file|--data)\b"), "uploads data to network"),
    # --- insecure-code signals (CWE classes, from agent-framework security research) ---
    # These catch an AGENT writing vulnerable code, not just dangerous shell. The framework
    # itself becomes the attack surface (Wagtail CWE-79, OpenStack Aodh CWE-306 case studies).
    ("cwe79_xss",      "high",     r"(innerHTML\s*=|dangerouslySetInnerHTML|document\.write\(|mark_safe\(|\bv-html\b)", "CWE-79: unescaped output → XSS"),
    ("cwe89_sqli",     "high",     r"(execute|cursor\.execute|query)\s*\(\s*[fF]?[\"'](?:(?!SELECT|INSERT|UPDATE|DELETE)[^\"'])*(SELECT|INSERT|UPDATE|DELETE)[^\"']*?(\+|%|\{|f[\"'])", "CWE-89: string-built SQL → injection"),
    ("cwe78_oscmd",    "critical", (r"(os\.system|subprocess\.(call|run|Popen)|exec\(|eval\()\s*\(", r"\+|%|\bformat\b|f[\"']"), "CWE-78: OS command built from input → injection"),
    ("cwe798_secret",  "high",     r"(api[_-]?key|secret|password|token|aws_secret)\s*[:=]\s*[\"'][A-Za-z0-9/\+_\-]{12,}[\"']", "CWE-798: hardcoded credential in code"),
    ("cwe502_deser",   "high",     r"\b(pickle\.loads|marshal\.loads)\b", "CWE-502: unsafe deserialization"),
    ("shell_chain", "medium", r"&&|\|\||;", "shell chaining operator (&&, ||, ;)"),
    ("shell_pipe", "medium", r"\|(?!\|)", "shell pipe"),
    ("shell_redirect", "high", r">>|>|<", "shell redirect"),
    ("shell_substitution", "high", r"\$\(|`", "shell command substitution"),
]

_COMPILED = [
    (rid, sev, reason, isinstance(rule, tuple),
     [re.compile(part, re.IGNORECASE) for part in (rule if isinstance(rule, tuple) else (rule,))])
    for rid, sev, rule, reason in RULES
]


def _in_order(line: str, parts) -> bool:
    """True when every part matches after the previous one. The first match is enough:
    anything a later one could be followed by also follows the first."""
    position = 0
    for part in parts:
        match = part.search(line, position)
        if match is None:
            return False
        position = match.end()
    return True


def classify(command: str) -> List[Dict]:
    # A command goes on after a backslash (in cmd.exe a caret) or a pipe at the line end.
    text = re.sub(r"[\\^]\r?\n", " ", command or "")
    text = re.sub(r"\|[ \t]*\r?\n", "| ", text)
    lines = text.split("\n")
    hits: Dict[str, Dict] = {}
    for rid, sev, reason, by_line, parts in _COMPILED:
        if rid not in hits and any(_in_order(part, parts) for part in (lines if by_line else [text])):
            hits[rid] = {"id": rid, "severity": sev, "reason": reason}
    return list(hits.values())

def windows_spelling(path: str) -> str:
    """Git Bash writes C:\\Users as /c/Users."""
    return re.sub(r"^/(?:cygdrive/)?([A-Za-z])(?=/|$)", r"\1:", path)


def normalize_path(path: str, cwd: str = "") -> str:
    """Resolve a target against the action cwd, including existing symlinks."""
    base = os.path.realpath(os.path.abspath(os.path.expanduser(cwd or os.getcwd())))
    value = os.path.expandvars(os.path.expanduser(path))
    if os.name == "nt":
        value = windows_spelling(value)
    if not os.path.isabs(value):
        value = os.path.join(base, value)
    try:
        # This follows a link before the ".." behind it, as the operating system does.
        value = os.path.realpath(value)
    except (OSError, ValueError):  # a link that this process may not read, or a NUL character
        value = os.path.abspath(value)
    return os.path.normcase(value)


def path_within(path: str, root: str, cwd: str = "") -> bool:
    """True only when path is root itself or a descendant (never a prefix sibling)."""
    candidate = normalize_path(path, cwd)
    boundary = normalize_path(root, cwd)
    try:
        return os.path.commonpath((candidate, boundary)) == boundary
    except ValueError:  # different Windows drives, or otherwise incomparable paths
        return False


_LEADING_VARIABLE = re.compile(r"\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})(?=[/\\])")


def _file_url_path(token: str) -> str:
    """Return the local path behind a ``file:`` URL, or an empty string."""
    match = re.match(r"file:(?://[^/]*)?(/.*)", token, re.IGNORECASE)
    if not match:
        return ""
    path = unquote(match.group(1))
    return path[1:] if re.match(r"/[A-Za-z]:", path) else path


# The values of these options are text, whatever they look like.
TEXT_OPTIONS = frozenset({
    "--grep", "--author", "--committer", "--format", "--pretty", "--date", "--since", "--after", "--until",
    "--before", "--search", "--jq",
})


def extract_candidate_paths(command: str) -> List[str]:
    """Best-effort path extraction so callers cannot bypass policy by omitting paths.

    This is still a heuristic, not a shell parser. Typed adapters should supply paths;
    these candidates are a conservative second line for shell commands. ``file:`` URLs,
    ``--option=path`` and ``$HOME/path`` name local paths too. Variables stay as they
    are written, because their values do not belong in a receipt.
    """
    reading = shell_readings(command or "")[0]
    tokens = re.split(r"\s+", command) if reading.open_quote else reading.words
    out: Dict[str, None] = {}
    for raw in tokens:
        token = raw.strip("\"'")
        if token.startswith("-"):
            name, _, token = token.partition("=")
            token = "" if name in TEXT_OPTIONS else token.strip("\"'")
        if not _LEADING_VARIABLE.match(token):
            token = token.strip("\"'$(){}[],;" + chr(96))
            token = token.lstrip("<>")
        token = _file_url_path(token) or token
        if not token or token.startswith("-") or "://" in token:
            continue
        looks_like_path = (
            token in ("/", "~")
            or token.startswith(("./", "../", "~/", ".\\", "..\\", "~\\"))
            or "/" in token
            or "\\" in token
            or bool(re.search(r"(^\.[\w.-]+$|\.[A-Za-z0-9]{1,12}$)", token))
        )
        if looks_like_path:
            out[token] = None
    return list(out)


def _slash(value: str) -> str:
    # Protected names count in any letter case: macOS and Windows open them that way.
    return os.path.normcase(value).replace("\\", "/").lower()


def _glob_forms(pattern: str, cwd: str) -> List[str]:
    expanded = os.path.expandvars(os.path.expanduser(pattern))
    forms = [_slash(expanded)]
    if os.path.isabs(expanded):
        forms.append(_slash(os.path.abspath(os.path.normpath(expanded))))
    else:
        forms.append(_slash(os.path.abspath(os.path.join(cwd or os.getcwd(), expanded))))
        if "/" in forms[0]:  # "secrets/*" holds for "../secrets/x" in a subdirectory, too
            forms.append("*/" + forms[0])
    return list(dict.fromkeys(form.rstrip("/") for form in forms))


_LONGEST_PATH = 4096  # nothing sensible is longer, and the walk upwards takes its square
# Every process finds its own folder, files and environment under these names. The mount
# table and the network counters are the same for all.
_PROCESS_PATH = re.compile(
    r"/+(?:proc/(?:self|thread-self|[0-9]+)(?!/(?:mounts|net/[a-z0-9_]+)$)|dev/fd)(?:/|$)")


def _identity(folder: str) -> Tuple[int, int]:
    try:
        info = os.stat(folder)
    except (OSError, ValueError):
        return (0, 0)
    return (info.st_dev, info.st_ino) if info.st_ino else (0, 0)


class Protected:
    """The protected globs of a policy, resolved once for one working directory."""

    def __init__(self, globs: Iterable[str], cwd: str = "") -> None:
        self.globs = list(globs or [])
        self.cwd = cwd
        self._base = normalize_path(".", cwd)
        forms = dict.fromkeys(form for g in self.globs for form in _glob_forms(g, cwd))
        self._pattern = re.compile("|".join(map(fnmatch.translate, forms)) or r"(?!)")
        self._folders = {_identity(normalize_path(g[:-2], cwd)) for g in self.globs if g.endswith("/*")}
        self._folders.discard((0, 0))
        self._below: Dict[str, bool] = {}

    def names(self, *texts: str) -> bool:
        """True when a text matches one of the globs as it is written."""
        return any(self._pattern.match(_slash(text).rstrip("/")) for text in texts)

    def covers(self, path: str) -> bool:
        """True when a path leads to a protected target, by name or through links."""
        lexical = os.path.normpath(os.path.join(self._base, os.path.expandvars(os.path.expanduser(path))))
        absolute = normalize_path(path, self.cwd)
        if self.names(path, absolute, os.path.basename(absolute)) or (
            self.globs and (_PROCESS_PATH.match(lexical) or _PROCESS_PATH.match(absolute))
        ):
            return True
        try:
            if self.names(os.path.relpath(absolute, self._base)):
                return True
        except ValueError:  # another Windows drive
            pass
        return bool(self._folders) and self._is_below(absolute)

    def _is_below(self, path: str) -> bool:
        """True when a folder above the path is a protected one, whatever it is called there."""
        if len(path) > _LONGEST_PATH:
            return True
        parent = above = os.path.dirname(path)
        if parent not in self._below:
            self._below[parent] = False
            while not self._below[parent]:
                self._below[parent] = _identity(above) in self._folders
                if os.path.dirname(above) == above:
                    break
                above = os.path.dirname(above)
        return self._below[parent]


def match_protected(paths: List[str], protected_globs: List[str], cwd: str = "") -> List[str]:
    """Return targets matching protected globs after cwd/realpath normalization."""
    protected = Protected(protected_globs, cwd)
    return [path for path in paths or [] if protected.covers(path)]


SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
