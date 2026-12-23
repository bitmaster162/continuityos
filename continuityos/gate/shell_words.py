"""Split a shell string into words and report syntax that is not literal text.

The gate classifies the argument vector of the first command. That is only sound when
the string is one simple command whose words mean what they say, so this module reports
next to the words themselves:

``compound``
    The string can run something besides its first command, or its words are rewritten
    in a way that cannot be followed statically: operators, substitutions, several
    lines, control characters, brace expansion, special quoting, unbalanced quotes.
``variable``
    A parameter or a named tilde (``~user``, ``~+``) stands for text that is unknown here.
``expands``
    A leading wildcard or a comment may change the words the program gets, including its
    options.

Nothing here is executed and nothing is expanded. Doubtful syntax is reported.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import os
import re

_OPERATORS = frozenset("&|;<>()")
_WILDCARDS = frozenset("*?[")
_SPECIAL_PARAMETERS = frozenset("_@*#?-$!=~^+")  # "=~^+" are zsh expansion flags
_AFTER_HOME = frozenset(["", "/", " ", "\t"])  # what may follow a plain "~"
_CMD_VARIABLE = re.compile(r"%[A-Za-z_][^%\r\n]*%")


@dataclass
class ShellWords:
    words: list[str] = field(default_factory=list)
    compound: bool = False
    variable: bool = False
    expands: bool = False
    open_quote: bool = False


class _Word:
    """The word being read.

    ``started`` tells an empty quoted word from no word. ``brace`` is 1 after an
    unquoted "{" and 2 once a "," or ".." follows it, quoted or not: the next unquoted
    "}" may then complete a brace expansion. Shells differ on the nesting, so it is
    not tracked.
    """

    def __init__(self, out: ShellWords) -> None:
        self.out = out
        self.chars: list[str] = []
        self.started = False
        self.brace = 0

    def add(self, char: str) -> None:
        if self.brace and (char == "," or (char == "." and self.chars[-1:] == ["."])):
            self.brace = 2
        self.chars.append(char)
        self.started = True

    def end(self) -> None:
        if self.started:
            self.out.words.append("".join(self.chars))
        self.chars.clear()
        self.started = False
        self.brace = 0

    def operator(self, char: str) -> None:
        self.end()
        self.out.words.append(char)
        self.out.compound = True


def split_posix(command: str) -> ShellWords:
    """Read ``command`` the way sh, bash and zsh do."""
    out = ShellWords()
    word = _Word(out)
    last_line_break = command.rfind("\n")
    quote = ""
    index = 0
    while index < len(command):
        char = command[index]
        following = command[index + 1: index + 2]
        index += 1
        if char < " " and char != "\t":
            # Inside quotes a line break is only text, but no one-line read needs it
            # and a misread quote would hide the next command.
            out.compound = True
            if quote:
                word.add(char)
            else:
                word.end()
        elif quote == "'":
            if char == "'":
                quote = ""
            else:
                word.add(char)
        elif char == "\\":
            if following == "\n":
                # Between words this only wraps a long command. Inside a word it can
                # join "$" with a name or complete a brace expansion.
                out.compound = out.compound or word.started
                index += 1
            elif following and (not quote or following in '$`"\\'):
                word.add(following)
                index += 1
            else:
                out.compound = out.compound or not following
                word.add(char)
        elif char == '"':
            quote = "" if quote else char
            word.started = True
        elif char == "`" or (char == "$" and following in ("(", "{", "[")):
            out.compound = True
            word.add(char)
        elif char == "$" and (following.isalnum() or following in _SPECIAL_PARAMETERS):
            out.variable = True
            word.add(char)
        elif quote:
            word.add(char)
        elif char == "'":
            quote = char
            word.started = True
        elif char in " \t":
            word.end()
        elif char in _OPERATORS:
            word.operator(char)
        else:
            if char == "$" and following in ("'", '"'):
                out.compound = True
            elif char == "#" and not word.started:
                # The program may never see the words of a comment. A comment also hides
                # quotes and a trailing backslash from the shell, but not the next line.
                out.expands = True
                out.compound = out.compound or last_line_break >= index
            elif char == "~" and not word.started and following not in _AFTER_HOME:
                out.variable = True
            elif char in _WILDCARDS and not word.chars:
                out.expands = True
            elif char == "{":
                word.brace = word.brace or 1
            elif char == "}" and word.brace == 2:
                out.compound = True
            word.add(char)
    out.open_quote = bool(quote)
    out.compound = out.compound or out.open_quote
    word.end()
    return out


def split_cmd(command: str) -> ShellWords:
    """Read ``command`` the way cmd.exe and the Windows C runtime do."""
    out = ShellWords()
    word = _Word(out)
    quoted = False
    index = 0
    while index < len(command):
        char = command[index]
        index += 1
        if char < " " and char != "\t":
            out.compound = True
            quoted = False
            word.end()
        elif char == '"':
            quoted = not quoted
            word.started = True
        elif char == "%" and _CMD_VARIABLE.match(command, index - 1):
            out.variable = True
            word.add(char)
        elif quoted:
            word.add(char)
        elif char in " \t":
            word.end()
        elif char in _OPERATORS:
            word.operator(char)
        elif char == "^":
            # The caret is dropped. It quotes the next character, which may be a caret,
            # an operator or, through a line break, the start of a new line.
            escaped = command[index: index + 1]
            index += 1
            out.compound = out.compound or escaped < " "
            word.add(escaped)
        else:
            word.add(char)
    out.open_quote = quoted
    out.compound = out.compound or quoted
    word.end()
    return out


def shell_readings(command: str) -> list[ShellWords]:
    """Return every reading that matters on this host.

    A Windows command string may reach cmd.exe or a POSIX shell such as Git Bash. The
    two disagree about quotes, so both readings count there.
    """
    if os.name == "nt":
        return [split_cmd(command), split_posix(command)]
    return [split_posix(command)]
