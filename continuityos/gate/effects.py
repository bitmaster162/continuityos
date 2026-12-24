"""Deterministic effect classification for governance preflight.

This layer classifies the exact typed action before execution policy is applied.
It is deliberately separate from shell-risk regexes: an ordinary remote mutation
such as ``git push`` or ``terraform apply`` is an effect even when it contains no
obviously dangerous shell syntax.

The default policy lets read-only effects run without a question, so a read is proven
rather than assumed: the executable is a bare name or lives in a system directory, a
shell string is one simple command, and the options are checked. The options of curl,
wget, kubectl, helm and "gh api" must be known to be harmless. git and gh have too many
for that, so there the ones that write a file, run a program or name another host count.
Whatever is not proven keeps an effect that needs confirmation.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any
from urllib.parse import urlsplit
import os
import re

from .shell_words import shell_readings
from .spec import ActionSpec

EFFECT_SCHEMA = "continuityos.gate.effect-classification/v1"
EFFECT_CLASSES = (
    "LOCAL_READ",
    "TYPED_LOCAL_MUTATION",
    "LOCAL_MUTATION",
    "DYNAMIC_CODE",
    "NETWORK_READ",
    "NETWORK_WRITE",
    "PACKAGE_MUTATION",
    "GIT_REMOTE_MUTATION",
    "CLOUD_CLI",
    "CLOUD_MUTATION",
    "INFRA_MUTATION",
    "REMOTE_SHELL",
    "REMOTE_ARTIFACT_MUTATION",
    "UNKNOWN_EXEC",
)

_REMOTE_OR_IRREVERSIBLE = {
    "NETWORK_WRITE",
    "PACKAGE_MUTATION",
    "GIT_REMOTE_MUTATION",
    "CLOUD_CLI",
    "CLOUD_MUTATION",
    "INFRA_MUTATION",
    "REMOTE_SHELL",
    "REMOTE_ARTIFACT_MUTATION",
}


# Directories whose programs keep their meaning when they are called by full path. Any
# other file named "git" or "cat" is just a file with that name.
_POSIX_SYSTEM_DIRS = frozenset({
    "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/opt/homebrew/bin",
})
_WINDOWS_SYSTEM_DIRS = frozenset({
    "c:/windows/system32", "c:/program files/git/cmd", "c:/program files/git/bin",
    "c:/program files/git/usr/bin", "c:/program files/git/mingw64/bin",
})


def _program(value: str, windows: bool | None = None) -> tuple[str, bool]:
    """Return the lowercase program name and whether that name can be trusted.

    The operating system resolves a bare name through PATH. A name with a directory
    must match a system directory exactly: ``./git`` and ``X=/git`` are not ``git``.
    """
    windows = os.name == "nt" if windows is None else windows
    directory, separator, name = str(value or "").replace("\\", "/").rpartition("/")
    lowered = name.lower()
    if windows:
        return lowered, not separator or directory.lower() in _WINDOWS_SYSTEM_DIRS
    if name != lowered or "\\" in value:
        return lowered, False
    return lowered, not separator or directory in _POSIX_SYSTEM_DIRS


def _is_planted(name: str, folders: Iterable[str]) -> bool:
    """True when a file in one of the folders answers to a bare program name.

    Windows searches the working directory before PATH.
    """
    suffixes = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD;.VBS;.JS;.WSF").lower().split(";")
    stem, _dot, suffix = name.rpartition(".")
    stem = stem if stem and "." + suffix in suffixes else name
    return any(
        os.path.isfile(os.path.join(folder, stem + ending)) for folder in folders if folder for ending in suffixes)


# Windows sends the user's login when it opens a path on another computer. Such a path has
# many spellings (\\\\host, //host, \\\\?\\UNC\\host, \\\\.\\Mup\\host, \\??\\UNC\\host), so the start counts.
_WINDOWS_NETWORK_PATH = re.compile(r"(?:-[^=]*=|-\w)?(?:[\\/]{2}|[\\/]\?\?[\\/])")


def _first_subcommand(args: list[str]) -> str:
    return args[1] if len(args) > 1 else ""


def _options(
    args: list[str], takes_value: frozenset[str], *, long_equals: bool = True
) -> Iterator[tuple[str, str]]:
    """Yield ``(option, value)`` pairs, and ``("", word)`` for positional words.

    Short options may be bundled (``-sXDELETE``) and carry the value in the same word.
    """
    index = 0
    while index < len(args):
        token = args[index]
        index += 1
        if token == "--":
            for word in args[index:]:
                yield "", word
            return
        if not token.startswith("-") or token == "-":
            yield "", token
        elif token.startswith("--"):
            name, equals, value = token.partition("=") if long_equals else (token, "", "")
            if name not in takes_value:
                # "--spider=off" is not "--spider": keep the word whole.
                yield token, ""
                continue
            if not equals:
                value = args[index] if index < len(args) else ""
                index += 1
            yield name, value
        else:
            for position, letter in enumerate(token[1:], start=2):
                if "-" + letter not in takes_value:
                    yield "-" + letter, ""
                    continue
                value = token[position:]
                if not value:
                    value = args[index] if index < len(args) else ""
                    index += 1
                yield "-" + letter, value
                break


# Without a scheme curl derives the protocol from names such as "dict.example.org".
_WEB_URL = re.compile(
    r"https?://\S+|(?!(?:dict|ftp|imap|ldap|pop3|smtp)\.)"
    r"(?:[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\])(?::[0-9]+)?(?:[/?#]\S*)?",
    re.IGNORECASE,
)


def _is_web_url(value: str) -> bool:
    """True for http(s) URLs and bare hosts. ``file:`` and hidden schemes are not."""
    return bool(_WEB_URL.fullmatch(value))


def _overrides_method(header: str) -> bool:
    """Some servers let a header turn a GET into another method."""
    return header.partition(":")[0].strip().lower() in {
        "x-http-method", "x-http-method-override", "x-method-override",
    }


def _is_discarded(value: str) -> bool:
    """True when output goes to standard output or to the null device."""
    return value in {"-", "/dev/null"} or (os.name == "nt" and value.lower() == "nul")


def _add(classes: set[str], basis: list[str], effect: str, why: str) -> None:
    classes.add(effect)
    if why not in basis:
        basis.append(why)


_PYTHON_NAME = re.compile(r"(?:python(?:[0-9]+(?:\.[0-9]+)?)?|py)(?:\.exe)?")


def _classify_dynamic_carrier(exe: str, args: list[str], classes: set[str], basis: list[str]) -> None:
    tail = args[1:]
    lowered = [token.lower() for token in tail]
    if exe.startswith("python") or exe in {"py", "py.exe"}:
        # "-v" is not a version query: it starts a verbose interpreter that reads stdin.
        if tail in (["--version"], ["-V"]) and _PYTHON_NAME.fullmatch(exe):
            _add(classes, basis, "LOCAL_READ", "Python version query is read-only")
        elif "-c" in lowered:
            _add(classes, basis, "DYNAMIC_CODE", "python -c executes caller-supplied code")
        else:
            _add(classes, basis, "DYNAMIC_CODE", "Python module/script execution can perform arbitrary effects")
    elif exe in {"node", "node.exe", "deno", "deno.exe", "bun", "bun.exe", "perl", "perl.exe", "ruby", "ruby.exe"}:
        if tail == ["--version"] or tail == ["-v"]:
            _add(classes, basis, "LOCAL_READ", f"{exe} version query is read-only")
        elif any(flag in lowered for flag in {"-e", "--eval"}):
            _add(classes, basis, "DYNAMIC_CODE", f"{exe} eval flag executes caller-supplied code")
        elif tail:
            _add(classes, basis, "DYNAMIC_CODE", f"{exe} script/module execution can perform arbitrary effects")
    elif exe in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}:
        if any(flag in lowered for flag in {"-command", "-c", "-encodedcommand", "-enc"}):
            _add(classes, basis, "DYNAMIC_CODE", "PowerShell command/eval carrier")
    elif exe in {"cmd", "cmd.exe"} and "/c" in lowered:
        _add(classes, basis, "DYNAMIC_CODE", "cmd /c executes caller-supplied command text")
    elif exe in {"sh", "bash", "zsh", "dash", "sh.exe", "bash.exe", "zsh.exe"} and "-c" in lowered:
        _add(classes, basis, "DYNAMIC_CODE", f"{exe} -c executes caller-supplied command text")


_GIT_READS = frozenset({
    "status", "diff", "log", "show", "rev-parse", "ls-files", "ls-tree", "cat-file",
})
_GIT_BRANCH_QUERIES = frozenset({
    "--list", "--show-current", "-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose",
    "--contains", "--no-contains", "--merged", "--no-merged", "--points-at", "--sort",
    "--format", "--color", "--no-color", "--column", "--no-column", "--abbrev",
    "--no-abbrev", "-i", "--ignore-case",
})
_GIT_LS_REMOTE_QUERIES = frozenset({
    "-h", "--heads", "-b", "--branches", "-t", "--tags", "--refs", "-q", "--quiet",
    "--exit-code", "--get-url", "--sort", "--symref",
})
_GIT_REMOTE_CHANGES = frozenset({
    "add", "remove", "rm", "rename", "set-url", "set-head", "set-branches", "prune", "update",
})


def _option_names(args: list[str]) -> set[str]:
    return {token.partition("=")[0] for token in args if token.startswith("-") and token != "-"}


def _abbreviates(names: set[str], option: str, other: str = "") -> bool:
    """Git accepts a shortened long option. ``other`` is a different, complete option."""
    return any(len(name) > 2 and option.startswith(name) and name != other for name in names)


def _is_git_remote(value: str) -> bool:
    """A remote name, URL or path. ``ext::`` and similar transports run a program."""
    host = value.partition("://")[2] or value
    return bool(value) and "::" not in value and not value.startswith("-") and not host.startswith("-")


def _classify_git(exe: str, args: list[str], classes: set[str], basis: list[str]) -> None:
    if exe not in {"git", "git.exe"}:
        return
    sub = _first_subcommand(args)
    rest = args[2:]
    names = _option_names(rest)
    if sub.lower() == "push":
        _add(classes, basis, "GIT_REMOTE_MUTATION", "git push mutates a remote repository")
    elif sub in _GIT_READS:
        _add(classes, basis, "LOCAL_READ", f"git {sub} reads local repository state")
        if _abbreviates(names, "--output"):
            _add(classes, basis, "LOCAL_MUTATION", f"git {sub} --output writes a local file")
        if (
            _abbreviates(names, "--ext-diff")
            or _abbreviates(names, "--textconv", "--text")
            or (sub == "cat-file" and _abbreviates(names, "--filters", "--filter"))
        ):
            _add(classes, basis, "DYNAMIC_CODE", f"git {sub} option runs a configured helper program")
    elif sub == "branch" and (
        not rest or (names & {"--list", "--show-current"} and names <= _GIT_BRANCH_QUERIES)
    ):
        _add(classes, basis, "LOCAL_READ", "git branch query reads local repository state")
    elif sub == "fetch":
        _add(classes, basis, "NETWORK_READ", "git fetch contacts a remote repository")
        _add(classes, basis, "LOCAL_MUTATION", "git fetch mutates local remote-tracking refs")
    elif sub == "ls-remote":
        _add(classes, basis, "NETWORK_READ", "git ls-remote reads a remote repository")
        if _abbreviates(names, "--upload-pack") or _abbreviates(names, "--exec"):
            _add(classes, basis, "DYNAMIC_CODE", "git ls-remote option names a program to run")
        elif not names <= _GIT_LS_REMOTE_QUERIES or not all(
            _is_git_remote(word) for word in rest if word not in names and not word.startswith("--sort=")
        ):
            _add(classes, basis, "UNKNOWN_EXEC", "git ls-remote arguments are not a proven read")
    elif sub == "remote":
        words = [word for word in rest if word not in {"-v", "--verbose"}]
        nested = words[0] if words else ""
        if not words:
            _add(classes, basis, "LOCAL_READ", "git remote query reads repository configuration")
        elif nested.lower() in _GIT_REMOTE_CHANGES:
            _add(classes, basis, "LOCAL_MUTATION", f"git remote {nested} mutates repository configuration/state")
        elif nested == "get-url" and names <= {"-v", "--verbose", "--push", "--all"}:
            _add(classes, basis, "LOCAL_READ", "git remote query reads repository configuration")
        elif nested == "show" and names <= {"-v", "--verbose", "-n"} and all(
            _is_git_remote(word) for word in words[1:] if word != "-n"
        ):
            _add(classes, basis, "NETWORK_READ", "git remote show queries the remote repository")
        else:
            _add(classes, basis, "UNKNOWN_EXEC", "git remote arguments are not a proven read")
    elif sub in {"pull", "clone"}:
        _add(classes, basis, "NETWORK_READ", f"git {sub} contacts a remote repository")
        _add(classes, basis, "LOCAL_MUTATION", f"git {sub} mutates local repository state")


_GH_API_VALUES = frozenset({
    "-X", "--method", "-f", "--raw-field", "-F", "--field", "-H", "--header", "--input",
    "-q", "--jq", "-t", "--template", "-p", "--preview", "--cache", "--hostname",
})
_GH_API_QUERIES = frozenset({
    "-i", "--include", "-q", "--jq", "-t", "--template", "-p", "--preview", "--cache",
    "--hostname", "--paginate", "--slurp", "--silent", "--verbose",
})


_GH_NESTED_READS = {
    "pr": {"view", "list", "status", "checks", "diff"},
    "issue": {"view", "list", "status"},
    "run": {"view", "list", "watch"},
    "workflow": {"view", "list"},
    "repo": {"view", "list"},
    "release": {"view", "list", "download"},
}


_GH_VALUES = frozenset({
    "-R", "--repo", "-q", "--jq", "-t", "--template", "--json", "-L", "--limit",
})
_GH_REPOSITORY = re.compile(r"(?:(?:https://)?(?:www\.)?github\.com/)?[\w.-]+/[\w.-]+/?", re.ASCII)


def _is_github(value: str) -> bool:
    """gh sends the enterprise token to every host that is not github.com."""
    host = urlsplit(value if "://" in value else "https://" + value).hostname or ""
    return host in {"github.com", "www.github.com", "api.github.com"}


def _gh_names_other_host(sub: str, args: list[str]) -> bool:
    for name, value in _options(args, _GH_VALUES):
        if name in {"-R", "--repo"} or (sub == "repo" and not name):
            # "owner/name" has no host. "git@host:owner/name" and "host/owner/name" have one.
            repository = value.removeprefix("=")
            if (":" in repository or repository.count("/") > 1) and not _GH_REPOSITORY.fullmatch(repository):
                return True
        elif not name and "://" in value and not _is_github(value):
            return True
    return False


def _gh_starts_browser(sub: str, nested: str, args: list[str]) -> bool:
    if sub == "browse":
        # "-n=false" and "--no-browser=false" take the promise back.
        return not {"-n", "--no-browser"} & set(args) or any(
            token.startswith("-") and "=" in token and not token.startswith(("--repo=", "--branch=", "--commit="))
            for token in args)
    names = {name.partition("=")[0] for name, _ in _options(args, _GH_VALUES)}
    # In "gh run list" the short option names a workflow.
    return "--web" in names or ("-w" in names and (sub, nested) != ("run", "list"))


def _gh_api_method(args: list[str]) -> str:
    """Return the method ``gh api`` will use, or "UNPROVEN" when it is not certain."""
    methods: set[str] = set()
    fields = False
    for name, value in _options(args, _GH_API_VALUES):
        if (not name and "://" in value and not _is_github(value)) or (
            name == "--hostname" and not _is_github(value)
        ):
            return "UNPROVEN"
        if name in {"-X", "--method"}:
            methods.add(value.upper())
        elif name in {"-f", "--raw-field"} or (name in {"-F", "--field"} and "=@" not in value):
            fields = True
        elif name in {"-H", "--header"}:
            if _overrides_method(value):
                return "UNPROVEN"
        elif name and name not in _GH_API_QUERIES:
            return "UNPROVEN"
    if not methods:
        return "POST" if fields else "GET"
    return methods.pop() if len(methods) == 1 else "UNPROVEN"


def _classify_gh(exe: str, args: list[str], classes: set[str], basis: list[str]) -> None:
    if exe not in {"gh", "gh.exe"}:
        return
    sub = _first_subcommand(args)
    if sub == "api":
        method = _gh_api_method(args[2:])
        if method in {"GET", "HEAD"}:
            _add(classes, basis, "NETWORK_READ", f"gh api {method} contacts GitHub")
        else:
            _add(classes, basis, "GIT_REMOTE_MUTATION", f"gh api {method or '<method>'} mutates GitHub state")
        return
    nested = args[2] if len(args) > 2 else ""
    if sub in {"status", "search", "help", "version", "browse"}:
        _add(classes, basis, "NETWORK_READ", f"gh {sub} may read GitHub state")
    elif nested in _GH_NESTED_READS.get(sub, ()):
        _add(classes, basis, "NETWORK_READ", f"gh {sub} {nested} reads GitHub state")
        if nested == "download":
            _add(classes, basis, "LOCAL_MUTATION", "gh release download writes local files")
    else:
        _add(classes, basis, "GIT_REMOTE_MUTATION", f"gh {sub or '<command>'} is not a proven read-only GitHub action")
        return
    if _gh_starts_browser(sub, nested, args[2:]):
        _add(classes, basis, "UNKNOWN_EXEC", f"gh {sub} starts the local browser")
    if _gh_names_other_host(sub, args[2:]):
        _add(classes, basis, "NETWORK_WRITE", f"gh {sub} may send the enterprise token to another host")


def _classify_packages(exe: str, args: list[str], classes: set[str], basis: list[str]) -> None:
    args = [token.lower() for token in args]
    package_verbs = {"install", "uninstall", "remove", "add", "update", "upgrade", "publish"}
    if exe.startswith("python") or exe in {"py", "py.exe"}:
        if len(args) >= 4 and args[1:3] == ["-m", "pip"] and args[3] in package_verbs:
            _add(classes, basis, "PACKAGE_MUTATION", f"pip {args[3]} mutates package/environment state")
    elif exe in {"pip", "pip.exe", "pip3", "pip3.exe"}:
        if _first_subcommand(args) in package_verbs:
            _add(classes, basis, "PACKAGE_MUTATION", f"pip {_first_subcommand(args)} mutates package/environment state")
    elif exe in {"npm", "npm.cmd", "pnpm", "pnpm.cmd", "yarn", "yarn.cmd", "bun", "bun.exe"}:
        sub = _first_subcommand(args)
        if sub in package_verbs or any(token in package_verbs for token in args[1:3]):
            _add(classes, basis, "PACKAGE_MUTATION", f"{exe} package operation mutates dependency state")
        elif sub in {"test", "run", "exec", "dlx"}:
            _add(classes, basis, "DYNAMIC_CODE", f"{exe} {sub} executes project/package code")
    elif exe in {"apt", "apt-get", "dnf", "yum", "brew", "choco", "choco.exe", "winget", "winget.exe"}:
        if _first_subcommand(args) in package_verbs:
            _add(classes, basis, "PACKAGE_MUTATION", f"{exe} {_first_subcommand(args)} mutates installed software")


_CURL_VALUES = frozenset({
    # short
    "-A", "-b", "-c", "-C", "-d", "-D", "-e", "-E", "-F", "-H", "-K", "-m", "-o",
    "-P", "-Q", "-r", "-t", "-T", "-u", "-U", "-w", "-x", "-X", "-y", "-Y", "-z",
    # long, only those whose value has to be understood below
    "--connect-timeout", "--cookie", "--cookie-jar", "--data", "--data-ascii",
    "--data-binary", "--data-raw", "--data-urlencode", "--dump-header", "--form",
    "--form-string", "--header", "--json", "--limit-rate", "--max-filesize",
    "--max-redirs", "--max-time", "--oauth2-bearer", "--output", "--range", "--referer",
    "--request", "--retry", "--retry-delay", "--retry-max-time", "--speed-limit",
    "--speed-time", "--upload-file", "--url", "--user", "--user-agent", "--write-out",
})
_CURL_READS = frozenset({
    "-0", "-1", "-2", "-3", "-4", "-6", "-A", "-e", "-f", "-g", "-h", "-i", "-I", "-k",
    "-L", "-m", "-N", "-q", "-r", "-s", "-S", "-u", "-v", "-V", "-#", "-y", "-Y",
    "--compressed", "--connect-timeout", "--disable", "--fail", "--fail-early",
    "--fail-with-body", "--globoff", "--head", "--help", "--http1.0", "--http1.1",
    "--http2", "--http3", "--include", "--insecure", "--ipv4", "--ipv6", "--limit-rate",
    "--location", "--max-filesize", "--max-redirs", "--max-time", "--no-buffer",
    "--no-progress-meter", "--oauth2-bearer", "--path-as-is", "--progress-bar",
    "--range", "--referer", "--retry", "--retry-all-errors", "--retry-connrefused",
    "--retry-delay", "--retry-max-time", "--show-error", "--silent", "--speed-limit",
    "--speed-time", "--tlsv1", "--tlsv1.0", "--tlsv1.1", "--tlsv1.2", "--tlsv1.3",
    "--user", "--user-agent", "--verbose", "--version",
})
_CURL_SENDS = frozenset({
    "-d", "--data", "--data-ascii", "--data-binary", "--data-raw", "--data-urlencode",
    "-F", "--form", "--form-string", "--json", "-T", "--upload-file",
})
_CURL_SAVES = frozenset({
    "-c", "--cookie-jar", "-J", "--remote-header-name", "-O", "--remote-name",
    "--remote-name-all", "--create-dirs", "--output-dir",
})
_WGET_VALUES = frozenset({
    "-a", "-e", "-i", "-n", "-o", "-O", "-P", "-t", "-T", "-U", "-w", "--body-data",
    "--body-file", "--connect-timeout", "--dns-timeout", "--header", "--max-redirect",
    "--method", "--output-document", "--post-data", "--post-file", "--read-timeout",
    "--referer", "--timeout", "--tries", "--user-agent", "--wait",
})
_WGET_READS = frozenset({
    "-4", "-6", "-h", "-q", "-S", "-t", "-T", "-U", "-V", "-w", "--connect-timeout",
    "--dns-timeout", "--help", "--https-only", "--inet4-only", "--inet6-only",
    "--max-redirect", "--no-cache", "--no-check-certificate", "--no-verbose", "--quiet",
    "--read-timeout", "--referer", "--server-response", "--spider", "--timeout",
    "--tries", "--user-agent", "--version", "--wait",
})


def _classify_curl(args: list[str], classes: set[str], basis: list[str]) -> None:
    _add(classes, basis, "NETWORK_READ", "curl contacts a network endpoint")
    for name, value in _options(args[1:], _CURL_VALUES, long_equals=False):
        if name in {"-X", "--request"}:
            proven = value.upper() in {"GET", "HEAD", "OPTIONS"}
            effect = "NETWORK_WRITE"
        elif name in _CURL_SENDS:
            proven, effect = False, "NETWORK_WRITE"
        elif name in {"-o", "--output", "-D", "--dump-header"}:
            proven, effect = _is_discarded(value), "LOCAL_MUTATION"
        elif name in _CURL_SAVES:
            proven, effect = False, "LOCAL_MUTATION"
        elif name in {"-H", "--header"}:
            proven = not value.startswith("@") and not _overrides_method(value)
            effect = "NETWORK_WRITE"
        elif name in {"-w", "--write-out"}:
            proven = not value.startswith("@") and "%output" not in value
            effect = "LOCAL_MUTATION"
        elif name in {"-b", "--cookie"}:
            proven, effect = "=" in value and not value.startswith("@"), "UNKNOWN_EXEC"
        elif name in {"", "--url"}:
            proven, effect = _is_web_url(value), "UNKNOWN_EXEC"
        else:
            proven, effect = name in _CURL_READS, "UNKNOWN_EXEC"
        if not proven:
            _add(classes, basis, effect, _NETWORK_REASONS[effect].format("curl"))


def _classify_wget(args: list[str], classes: set[str], basis: list[str]) -> None:
    _add(classes, basis, "NETWORK_READ", "wget contacts a network endpoint")
    saves = True
    for name, value in _options(args[1:], _WGET_VALUES):
        if name in {"-O", "--output-document"}:
            proven, effect = _is_discarded(value), "LOCAL_MUTATION"
            saves = False
        elif name == "--method":
            proven, effect = value.upper() in {"GET", "HEAD", "OPTIONS"}, "NETWORK_WRITE"
        elif name in {"--post-data", "--post-file", "--body-data", "--body-file"}:
            proven, effect = False, "NETWORK_WRITE"
        elif name == "--header":
            proven, effect = not _overrides_method(value), "NETWORK_WRITE"
        elif name == "-n":
            proven, effect = value == "v", "UNKNOWN_EXEC"
        elif not name:
            proven, effect = _is_web_url(value), "UNKNOWN_EXEC"
        else:
            proven, effect = name in _WGET_READS, "UNKNOWN_EXEC"
            saves = saves and name != "--spider"
        if not proven:
            _add(classes, basis, effect, _NETWORK_REASONS[effect].format("wget"))
    if saves:
        _add(classes, basis, "LOCAL_MUTATION", _NETWORK_REASONS["LOCAL_MUTATION"].format("wget"))


_NETWORK_REASONS = {
    "NETWORK_WRITE": "{} request can mutate remote state",
    "LOCAL_MUTATION": "{} option writes local filesystem state",
    "UNKNOWN_EXEC": "{} arguments are not a proven read-only request",
}


def _classify_network(exe: str, args: list[str], classes: set[str], basis: list[str]) -> None:
    if exe in {"curl", "curl.exe"}:
        _classify_curl(args, classes, basis)
    elif exe in {"wget", "wget.exe"}:
        _classify_wget(args, classes, basis)


def _classify_cloud(exe: str, args: list[str], classes: set[str], basis: list[str]) -> None:
    if exe not in {"aws", "aws.exe", "az", "az.exe", "gcloud", "gcloud.exe"}:
        return
    args = [token.lower() for token in args]
    _add(classes, basis, "CLOUD_CLI", f"{exe} crosses a cloud-provider authority boundary")
    mutation_tokens = {
        "apply", "create", "delete", "destroy", "deploy", "import", "modify",
        "patch", "put", "remove", "restart", "run-instances", "set", "start",
        "stop", "terminate", "undeploy", "update", "upload", "write",
    }
    if any(token in mutation_tokens for token in args[1:]):
        _add(classes, basis, "CLOUD_MUTATION", f"{exe} command contains a cloud mutation verb")
    if exe in {"aws", "aws.exe"} and len(args) >= 4 and args[1:3] == ["s3", "cp"]:
        if any(token.startswith("s3://") for token in args[3:]):
            destination = args[-1]
            if destination.startswith("s3://"):
                _add(classes, basis, "CLOUD_MUTATION", "aws s3 cp writes to remote object storage")


# Reading state goes through the configured backend only. The other read-like commands
# start provider plugins or download modules named by the working directory.
_TERRAFORM_READS = frozenset({"version", "output"})
_TERRAFORM_NESTED_READS = {"state": {"list", "pull"}, "workspace": {"list", "show"}}
_TERRAFORM_RUNS_PLUGINS = frozenset({
    "plan", "show", "validate", "graph", "providers", "console", "test", "get",
})
_KUBECTL_READS = frozenset({
    "-n", "--namespace", "--context", "--request-timeout", "-v", "--v", "-h", "--help",
    "--match-server-version", "--warnings-as-errors", "--disable-compression",
    # get, describe, events
    "-A", "--all-namespaces", "-o", "--output", "-l", "--selector", "-L", "--label-columns",
    "-f", "--filename", "-R", "--recursive", "--field-selector", "--sort-by", "--show-labels",
    "--show-kind", "--show-managed-fields", "--show-events", "--no-headers", "--chunk-size",
    "--ignore-not-found", "--raw", "--subresource", "--server-print", "--template",
    "--allow-missing-template-keys", "-w", "--watch", "--watch-only", "--output-watch-events",
    # logs
    "-c", "--container", "--all-containers", "--all-pods", "--follow", "-p", "--previous",
    "--prefix", "--since", "--since-time", "--tail", "--timestamps", "--limit-bytes",
    "--max-log-requests", "--ignore-errors", "--pod-running-timeout",
    # version, explain, api-resources, diff
    "--client", "--api-version", "--api-group", "--cached", "--categories", "--namespaced",
    "--verbs", "--server-side", "--field-manager", "--force-conflicts", "--concurrency",
})
_HELM_READS = frozenset({
    "-n", "--namespace", "--kube-context", "--debug", "-h", "--help", "-o", "--output",
    "--color", "--colour",
    # list, status, get, history
    "-A", "--all-namespaces", "-a", "--all", "--deployed", "--failed", "--pending",
    "--superseded", "--uninstalled", "--uninstalling", "--filter", "-l", "--selector", "-m",
    "--max", "--offset", "-d", "--date", "-r", "--reverse", "-q", "--short", "--no-headers",
    "--time-format", "--revision", "--show-resources", "--show-desc", "--template",
    # show, template, lint, version
    "--version", "--devel", "--repo", "-f", "--values", "--set", "--set-string", "--set-json",
    "--set-literal", "--set-file", "-s", "--show-only", "--api-versions", "--kube-version",
    "--include-crds", "--skip-crds", "--skip-tests", "--no-hooks", "--is-upgrade",
    "--release-name", "--name-template", "-g", "--generate-name", "--strict", "--quiet",
    "--with-subcharts", "--skip-schema-validation", "--jsonpath", "--client",
})
_CLUSTER_OVERRIDES = frozenset({
    "--server", "--kubeconfig", "--token", "--username", "--password",
    "--client-key", "--client-certificate", "--certificate-authority",
    "--insecure-skip-tls-verify", "--tls-server-name", "--kube-apiserver",
    "--kube-token", "--kube-ca-file", "--kube-insecure-skip-tls-verify",
    "--kube-tls-server-name", "--post-renderer", "--post-renderer-args",
})
_CLUSTER_FILE_OUTPUTS = frozenset({
    "--cache-dir", "--dependency-update", "--log-dir", "--log-file", "--output-dir",
    "--profile", "--profile-output",
})


_URL_SCHEME = re.compile(r"([\w+.-]+)://")


def _classify_cluster_options(
    exe: str, args: list[str], classes: set[str], basis: list[str]
) -> None:
    # "-f" takes a file name except in "kubectl logs", where it means "follow".
    takes_value = frozenset({"-n", "-o", "-l", "-L", "-k", "-c", "-s", "-v"}) | (
        frozenset() if args[1] == "logs" else frozenset({"-f"})
    )
    is_kubectl = exe.startswith("kubectl")
    names = {
        name.partition("=")[0].replace("_", "-")
        for name, _ in _options(args[2:], takes_value) if name and not name[1:].isdigit()
    }
    if names & _CLUSTER_OVERRIDES or (is_kubectl and "-s" in names):
        _add(classes, basis, "DYNAMIC_CODE",
             f"{exe} option can run a credential or rendering program or redirect cluster credentials")
    if names & _CLUSTER_FILE_OUTPUTS:
        _add(classes, basis, "LOCAL_MUTATION", f"{exe} option writes local filesystem state")
    if names - (_KUBECTL_READS if is_kubectl else _HELM_READS) - _CLUSTER_OVERRIDES - _CLUSTER_FILE_OUTPUTS:
        _add(classes, basis, "UNKNOWN_EXEC", f"{exe} arguments are not a proven read")
    if not is_kubectl and any(
        scheme.lower() not in {"http", "https", "oci"} for token in args for scheme in _URL_SCHEME.findall(token)
    ):
        _add(classes, basis, "DYNAMIC_CODE", "helm starts a downloader plugin for other URL schemes")


def _classify_infra(exe: str, args: list[str], classes: set[str], basis: list[str]) -> None:
    if exe in {"terraform", "terraform.exe", "tofu", "tofu.exe"}:
        words = args[1:]
        while words and words[0].startswith("-chdir="):
            words = words[1:]
        sub = words[0] if words else ""
        nested = words[1] if len(words) > 1 else ""
        if words in (["-version"], ["--version"], ["-v"], ["-help"], ["--help"], ["-h"]):
            _add(classes, basis, "LOCAL_READ", f"{exe} version/help query is read-only")
        elif sub in _TERRAFORM_READS or nested in _TERRAFORM_NESTED_READS.get(sub, ()):
            _add(classes, basis, "NETWORK_READ", f"{exe} {sub} may read provider/infrastructure state")
        elif sub in {"init", "fmt"}:
            _add(classes, basis, "LOCAL_MUTATION", f"{exe} {sub} mutates local infrastructure workspace state")
            if sub == "init":
                _add(classes, basis, "NETWORK_READ", f"{exe} init may download providers/modules")
        elif sub in _TERRAFORM_RUNS_PLUGINS or (sub == "state" and nested == "show"):
            _add(classes, basis, "NETWORK_READ", f"{exe} {sub} may read provider/infrastructure state")
            _add(classes, basis, "DYNAMIC_CODE", f"{exe} {sub} runs plugins or modules from the working directory")
        else:
            _add(classes, basis, "INFRA_MUTATION", f"{exe} {sub or '<command>'} is not a proven read-only infrastructure action")
    elif exe in {"kubectl", "kubectl.exe"}:
        sub = _first_subcommand(args)
        if sub in {"get", "describe", "logs", "version", "explain", "diff", "api-resources", "api-versions"}:
            _add(classes, basis, "NETWORK_READ", f"kubectl {sub} reads cluster state")
            _classify_cluster_options(exe, args, classes, basis)
        else:
            _add(classes, basis, "INFRA_MUTATION", f"kubectl {sub or '<command>'} is not a proven read-only cluster action")
    elif exe in {"helm", "helm.exe"}:
        sub = _first_subcommand(args)
        if sub in {"list", "status", "get", "history", "show", "template", "lint", "version"}:
            _add(classes, basis, "NETWORK_READ", f"helm {sub} is read-only or render-only")
            _classify_cluster_options(exe, args, classes, basis)
        else:
            _add(classes, basis, "INFRA_MUTATION", f"helm {sub or '<command>'} is not a proven read-only release action")


def _classify_remote_tools(exe: str, args: list[str], classes: set[str], basis: list[str]) -> None:
    if exe in {"ssh", "ssh.exe", "mosh", "mosh.exe"}:
        _add(classes, basis, "REMOTE_SHELL", f"{exe} can execute against a remote host")
    elif exe in {"scp", "scp.exe", "sftp", "sftp.exe", "rsync", "rsync.exe"}:
        _add(classes, basis, "REMOTE_ARTIFACT_MUTATION", f"{exe} transfers data across a remote boundary")
    elif exe in {"docker", "docker.exe", "podman", "podman.exe"}:
        sub = _first_subcommand(args)
        if sub == "push":
            _add(classes, basis, "REMOTE_ARTIFACT_MUTATION", f"{exe} push mutates a remote image registry")
        elif sub in {"pull", "build", "run", "compose"}:
            _add(classes, basis, "LOCAL_MUTATION", f"{exe} {sub} mutates local container/runtime state")
            if sub == "pull":
                _add(classes, basis, "NETWORK_READ", f"{exe} pull reads a remote registry")
            else:
                _add(classes, basis, "DYNAMIC_CODE", f"{exe} {sub} can execute workload/build instructions")


_SAFE_LOCAL_READS = frozenset({
    "ls", "dir", "pwd", "whoami", "hostname", "echo", "printf",
    "cat", "type", "head", "tail", "wc", "where", "which", "stat",
})
_HOSTNAME_QUERIES = frozenset({
    "-a", "-A", "-d", "-f", "-i", "-I", "-s", "--alias", "--all-fqdns",
    "--all-ip-addresses", "--domain", "--fqdn", "--ip-address", "--long", "--short",
})
# The shell builtin evaluates code in "-v 'a[$(…)]'", and zsh also does so for "%n".
_PLAIN_FORMAT = re.compile(r"(?:[^%]|%%|%-?[0-9]*s)*")
# Programs that only print their arguments, so an unknown argument is harmless.
_PRINTERS = frozenset({"echo", "printf"})
# Programs with options that turn a read into something else.
_OPTION_SENSITIVE = frozenset({
    "git", "git.exe", "gh", "gh.exe", "curl", "curl.exe", "wget", "wget.exe",
    "terraform", "terraform.exe", "tofu", "tofu.exe", "kubectl", "kubectl.exe",
    "helm", "helm.exe", "hostname",
})
_HTTP_METHOD = re.compile(r"\s*(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE|TRACE|CONNECT)\b", re.IGNORECASE)


def _is_local_read(exe: str, args: list[str]) -> bool:
    if exe == "hostname":  # a name would be set as the new host name
        return set(args[1:]) <= _HOSTNAME_QUERIES
    if exe == "printf":
        return len(args) > 1 and args[1][:1] != "-" and bool(_PLAIN_FORMAT.fullmatch(args[1]))
    return exe in _SAFE_LOCAL_READS


def _classify_vector(
    tool: str, args: list[str], cwd: str, classes: set[str], basis: list[str],
    *, variable: bool = False, expands: bool = False,
) -> None:
    """Add the effects of one argument vector."""
    if tool == "git" and (not args or _program(args[0])[0] not in {"git", "git.exe"}):
        args = ["git", *args]
    if not args:
        return
    exe, trusted = _program(args[0])
    lowered = [token.lower() for token in args]
    found: set[str] = set()
    _classify_dynamic_carrier(exe, args, found, basis)
    _classify_git(exe, args, found, basis)
    _classify_gh(exe, args, found, basis)
    _classify_packages(exe, args, found, basis)
    _classify_network(exe, args, found, basis)
    _classify_cloud(exe, args, found, basis)
    _classify_infra(exe, args, found, basis)
    _classify_remote_tools(exe, lowered, found, basis)
    if not found and _is_local_read(exe, args):
        _add(found, basis, "LOCAL_READ", f"{exe} is an explicit local read/query command")
    if not found and exe in {"pytest", "pytest.exe"}:
        _add(found, basis, "DYNAMIC_CODE", "pytest executes project test code and plugins")
    if tool in {"exec", "shell", "git"}:
        if not found:
            _add(found, basis, "UNKNOWN_EXEC", f"unclassified executable {exe!r} requires explicit confirmation")
        if not trusted:
            _add(found, basis, "UNKNOWN_EXEC", f"{exe!r} is called from outside the system program directories")
        if os.name == "nt":
            if _is_planted(exe, (cwd, os.getcwd())):
                _add(found, basis, "UNKNOWN_EXEC", f"a file in the working directory answers to {exe!r}")
            if any(_WINDOWS_NETWORK_PATH.match(token) for token in args):
                _add(found, basis, "UNKNOWN_EXEC", "a network path sends the Windows login to another computer")
    if (variable and exe not in _PRINTERS) or (expands and exe in _OPTION_SENSITIVE):
        _add(found, basis, "DYNAMIC_CODE", f"shell expansion can change the arguments of {exe}")
    classes |= found


def classify_effects(spec: ActionSpec) -> dict[str, Any]:
    """Return a server-derived effect classification for one exact action."""
    classes: set[str] = set()
    basis: list[str] = []
    args = [str(value) for value in (spec.args or [])]
    command = spec.command if isinstance(spec.command, str) else ""
    if spec.tool in {"shell", "git"} and command.strip():
        # Substitutions and redirections are reported even inside quotes.
        compound = bool(re.search(r"(?:&&|\|\||;|`|\$\(|>|<)", command))
        vectors = []
        for reading in shell_readings(command):
            compound = compound or reading.compound
            vectors.append(reading.words)
            _classify_vector(spec.tool, reading.words, spec.cwd, classes, basis,
                             variable=reading.variable, expands=reading.expands)
        if compound:
            _add(classes, basis, "DYNAMIC_CODE", "compound shell syntax requires explicit review")
        if args and args not in vectors:
            _classify_vector(spec.tool, args, spec.cwd, classes, basis)
    elif args or spec.tool == "git":
        _classify_vector(spec.tool, args, spec.cwd, classes, basis)

    if spec.tool == "file.read":
        _add(classes, basis, "LOCAL_READ", "typed file.read action")
    elif spec.tool in {"file.write", "file.delete"}:
        _add(classes, basis, "TYPED_LOCAL_MUTATION", f"typed {spec.tool} action")
    elif spec.tool == "http":
        # The method may come from typed metadata or lead the command ("POST https://…").
        verb = _HTTP_METHOD.match(command)
        methods = {verb.group(1).upper()} if verb else set()
        if (spec.meta or {}).get("method") or not verb:
            methods.add(str((spec.meta or {}).get("method", "GET")).upper())
        for method in sorted(methods):
            if method in {"GET", "HEAD", "OPTIONS"}:
                _add(classes, basis, "NETWORK_READ", f"typed HTTP {method}")
            else:
                _add(classes, basis, "NETWORK_WRITE", f"typed HTTP {method}")

    if not classes and spec.tool == "exec" and command.strip():
        _add(classes, basis, "UNKNOWN_EXEC", "exec action has no argument vector to classify")
    if not classes:
        _add(classes, basis, "LOCAL_READ", "no typed executable effect was supplied")
    ordered = [effect for effect in EFFECT_CLASSES if effect in classes]
    return {
        "schema": EFFECT_SCHEMA,
        "classes": ordered,
        "remote_or_irreversible": bool(set(ordered) & _REMOTE_OR_IRREVERSIBLE),
        "basis": basis,
    }
