"""Find protected files behind words that do not look like a path.

``classifier.extract_candidate_paths`` sees ``conf/app.env``. It does not see ``id_rsa``,
``conf/app.en?``, a link with a harmless name, or a folder whose files Git would print. This
module looks such words up in the file system, within a fixed budget: a command that is too
large to check counts as one that touches a protected path.
"""
from __future__ import annotations

from typing import FrozenSet, Iterable, Iterator, List, Optional
import fnmatch
import os
import re

from .classifier import (_LONGEST_PATH, _PROCESS_PATH, Protected, TEXT_OPTIONS, normalize_path,
                         windows_spelling)

_WILDCARD = re.compile(r"[*?\[]")
_SEPARATORS = "\\/" if os.name == "nt" else "/"
_DRIVE = re.compile(r"[A-Za-z]:[\\/]" if os.name == "nt" else r"(?!)")
# An absolute path, a home folder, or ".." as a part of the path.
_OUTSIDE = re.compile(r"[~\\/]|[A-Za-z]:|(?:.*[\\/])?\.\.(?:[\\/]|$)", re.DOTALL)


class _Unclear(Exception):
    """The files behind a word cannot be told, or not within the budget."""


class _Files:
    """Look up the files behind words, within one budget for a whole command."""

    MAX_STEPS = 20_000
    MAX_PATHS = 2_000

    def __init__(self, cwd: str) -> None:
        self.base = os.path.abspath(os.path.expanduser(cwd or os.getcwd()))
        self.left = self.MAX_STEPS

    def spend(self, steps: int) -> None:
        self.left -= steps
        if self.left < 0:
            raise _Unclear

    def lead_to(self, protected: Protected, *paths: str) -> bool:
        self.spend(10 * len(paths))  # resolving a path costs about as much as listing ten names
        return any(map(protected.covers, paths))

    def _entries(self, folder: str, dotted: bool = False) -> Iterator[os.DirEntry]:
        try:
            with os.scandir(folder) as listing:
                for entry in listing:
                    self.spend(1)
                    if dotted or not entry.name.startswith("."):
                        yield entry
        except OSError:
            return

    def below(self, folder: str, skip: str = "") -> Iterator[os.DirEntry]:
        """Everything in a folder and its subfolders, hidden names included."""
        folders = [folder]
        while folders:
            for entry in self._entries(folders.pop(), dotted=True):
                if entry.name != skip:
                    yield entry
                    if entry.is_dir(follow_symlinks=False):
                        folders.append(entry.path)

    def expand(self, word: str) -> List[str]:
        """The existing paths behind a shell wildcard.

        ``**`` counts as recursive, as in zsh. A leading dot needs a literal dot, which is the
        default of every shell. Character classes are widened to ``*``, because shells and
        fnmatch disagree about them.
        """
        if len(word) > _LONGEST_PATH:
            raise _Unclear
        value = os.path.expanduser(word)
        if os.name == "nt":
            value = windows_spelling(value)
        drive, rest = os.path.splitdrive(os.path.join(self.base, value))
        found = [drive + os.sep]
        for part in filter(None, re.split(r"[\\/]" if os.name == "nt" else "/", rest)):
            if "[" in part:
                part = part[:part.index("[")] + "*" + part[max(part.rfind("]"), part.index("[")) + 1:]
            if len(part) > 1 and not part.strip("*"):
                given = len(found)
                for index, folder in enumerate(found):  # grows while it is read
                    if index < given or not os.path.islink(folder):
                        found.extend(entry.path for entry in self._entries(folder))
            elif "*" in part or "?" in part:
                pattern = re.compile(fnmatch.translate(part.lower()))
                dotted = part.startswith(".")
                # In some shells ".*" and ".?" also stand for the folder above.
                above = [name for name in (".", "..") if dotted and pattern.match(name)]
                found = [os.path.join(folder, name) for folder in found for name in above] + [
                    entry.path for folder in found for entry in self._entries(folder, dotted)
                    if pattern.match(entry.name.lower())]
            else:
                found = [os.path.join(folder, part) for folder in found]
            self.spend(len(found))
            if len(found) > self.MAX_PATHS or any(map(_PROCESS_PATH.match, found)):
                raise _Unclear
        exists = os.path.isdir if word[-1:] in ("/", "\\") else os.path.lexists
        return [path for path in found if exists(path)]


# These programs print names and properties, never what is inside a file.
_NAMES_ONLY = frozenset({
    "ls", "dir", "echo", "printf", "pwd", "stat", "which", "where", "whoami", "hostname",
})
# These options of git diff, log and show replace the file contents with a summary.
_GIT_SUMMARIES = frozenset({
    "--stat", "--shortstat", "--numstat", "--dirstat", "--summary", "--name-only", "--name-status",
    "--quiet", "-s", "--no-patch",
})
# These do not bring the contents back.
_GIT_NEUTRAL = frozenset({
    "--oneline", "--graph", "--all", "--branches", "--tags", "--remotes", "--decorate", "--no-decorate",
    "--format", "--pretty", "--date", "--since", "--after", "--until", "--before", "--author", "--committer",
    "--grep", "-i", "--max-count", "--skip", "--reverse", "--merges", "--no-merges", "--first-parent",
    "--follow", "--abbrev-commit", "--color", "--no-color", "--diff-filter", "--topo-order", "--date-order",
    "--cached", "--staged", "--merge-base", "--find-renames", "-M", "-w", "-z",
})


class _Command:
    """The words of one command, read with the question whether it prints file contents."""

    def __init__(self, words: List[str], tool: str, protected: Protected) -> None:
        self.protected = protected
        # Only the names count when nothing is printed: every file below a protected home
        # directory would match otherwise, although "ls" there raises no question.
        self.bare = Protected((g for g in protected.globs if "/" not in g and not g.startswith("~")), protected.cwd)
        # These folders have the same name in every checkout, so the history may still hold them.
        self.folders = Protected((
            g for g in protected.globs
            if g.endswith("/*") and not g.startswith(("~", "/")) and not os.path.isabs(g)), protected.cwd)
        self.files = _Files(protected.cwd)
        self.own_folder = ".git"
        program = re.split(r"[\\/]", words[0])[-1].lower().removesuffix(".exe") if words else ""
        is_git = program == "git" or tool == "git"
        operands = self._git_operands(words[program == "git":]) if is_git else None
        self.git_operands = operands or frozenset()
        self.prints_contents = operands is not None if is_git else program not in _NAMES_ONLY

    def _git_operands(self, words: List[str]) -> Optional[FrozenSet[str]]:
        """What git diff, log or show is asked to print, or None when no contents are printed."""
        if words[:1] not in (["diff"], ["log"], ["show"]):
            return None
        options = words[1:words.index("--")] if "--" in words else words[1:]
        names = {word.partition("=")[0] for word in options
                 if word.startswith("-") and not re.fullmatch(r"-n?[0-9]*", word)}
        if names <= _GIT_SUMMARIES | _GIT_NEUTRAL and (words[0] == "log" or names & _GIT_SUMMARIES):
            return None
        operands = frozenset(word for word in words[1:] if not word.startswith("-"))
        if words[0] == "diff" and ("--no-index" in names or self._may_leave_repository(operands)):
            self.own_folder = ""
        return operands

    def _may_leave_repository(self, operands: FrozenSet[str]) -> bool:
        """Git leaves out its own folder. But "git diff" becomes a plain comparison of any two
        folders outside a repository, and when one of them is outside of it."""
        if any(_OUTSIDE.match(operand) for operand in operands):
            return True
        folder = self.files.base
        while not os.path.exists(os.path.join(folder, ".git")):
            if os.path.dirname(folder) == folder:
                return True
            folder = os.path.dirname(folder)
        return False

    def _is_shown_by_git(self, operand: str) -> bool:
        """Git prints every file below a folder and has wildcards of its own, whose ``*``
        matches ``/`` as well, so a wildcard counts as the folder in front of it. A leading
        ``:`` starts the special pathspecs, such as ``:/name`` and ``:!name``."""
        if operand.startswith(":"):
            return True
        folder = operand
        wildcard = _WILDCARD.search(operand)
        if wildcard:
            folder = operand[:wildcard.start()].rpartition("/")[0] or ("/" if operand[0] == "/" else ".")
        path = normalize_path(folder, self.protected.cwd)
        if os.path.isfile(path):
            return self.files.lead_to(self.protected, folder)
        content = os.path.join(folder, "x")
        if not os.path.isdir(path):  # a branch, a tag or a folder that is gone
            return self.files.lead_to(self.folders, content)
        return self.files.lead_to(self.protected, content) or any(
            self.protected.names(entry.name, entry.path) for entry in self.files.below(path, self.own_folder))

    def _names_file(self, text: str) -> bool:
        if any(separator in text for separator in _SEPARATORS):
            return True
        path = os.path.join(self.files.base, text)
        return bool(text) and (os.path.islink(path) or (self.prints_contents and os.path.isfile(path)))

    def is_protected(self, word: str) -> bool:
        value = word
        if word.startswith("-"):  # --option=value or -ovalue
            name, _, value = word.partition("=")
            if name in TEXT_OPTIONS:
                return False
            value = value or ("" if word.startswith("--") else word[2:])
        if not value or "://" in value or "\0" in value:
            return False
        if self.bare.names(*re.split(r"[\\/:=,;]", value)):
            return True
        # "HEAD:conf/key", "template-file=conf/key" and, in cmd.exe, "a,conf\\key" name files, too.
        parts = [] if _DRIVE.match(value) else re.split(r"[:=,;]", value)
        if len(parts) > 1 and self.files.lead_to(self.protected, *filter(self._names_file, parts)):
            return True
        if word in self.git_operands:
            return self._is_shown_by_git(word)
        in_folder = any(separator in value for separator in _SEPARATORS)
        if _WILDCARD.search(value):
            return self.files.lead_to(
                self.protected if in_folder or self.prints_contents else self.bare, *self.files.expand(value))
        # A word with a separator already counts as a path.
        return not in_folder and self._names_file(value) and self.files.lead_to(self.protected, value)


def match_protected_words(words: List[str], protected_globs: Iterable[str], cwd: str = "",
                          tool: str = "shell") -> List[str]:
    """Return the words of one command that name a protected target without looking like a path."""
    protected = Protected(protected_globs, cwd)
    if not protected.globs:
        return []
    command = _Command(words, tool, protected)
    out = []
    for word in dict.fromkeys(words):
        try:
            hit = command.is_protected(word)
        except _Unclear:
            hit = True
        if hit:
            out.append(word)
    return out
