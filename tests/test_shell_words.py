"""The shell reader must agree with real shells about what is literal text."""
import os
import shutil
import subprocess

import pytest

from continuityos.gate import shell_words
from continuityos.gate.shell_words import split_cmd, split_posix


@pytest.mark.parametrize(
    ("command", "words"),
    [
        ("git status", ["git", "status"]),
        ("  ls\t-la  ", ["ls", "-la"]),
        ("echo 'a b' \"c d\" e\\ f", ["echo", "a b", "c d", "e f"]),
        ("echo '' x", ["echo", "", "x"]),
        ("echo \"it's\" 'a&b' \"a|b\" c\\&d", ["echo", "it's", "a&b", "a|b", "c&d"]),
        ("echo \"a\\qb\" \"a\\\"b\"", ["echo", "a\\qb", 'a"b']),
        ("curl -s \\\n  https://example.invalid", ["curl", "-s", "https://example.invalid"]),
        ("git show HEAD@{1}", ["git", "show", "HEAD@{1}"]),
        ("git log @{u}..", ["git", "log", "@{u}.."]),
        ("ls src/*.py", ["ls", "src/*.py"]),
    ],
)
def test_literal_commands_are_read_word_for_word(command, words):
    result = split_posix(command)
    assert result.words == words
    assert (result.compound, result.variable, result.expands) == (False, False, False)


@pytest.mark.parametrize(
    "command",
    [
        "ls\nx", "ls\r\nx", "ls & x", "ls &", "ls; x", "ls | x", "ls && x", "(ls)", "ls > f", "ls < f",
        "ls `x`", "ls $(x)", "ls \"$(x)\"", "ls ${X:-y}", "ls \"${X:-y}\"", "ls $'\\x2d'", "ls $\"y\"",
        "ls {a,b}", "ls {1..3}", "ls {\"a\",b}", "ls 'x", "ls \"x", "ls x\\", "ls # y \\\n x", "ls \x00",
        "ls \"a\nb\"", "ls $\\\nX", "ls {a.\\\n.b}",
    ],
)
def test_syntax_beyond_one_literal_command_is_compound(command):
    assert split_posix(command).compound is True


@pytest.mark.parametrize("command", ["ls $X", "ls \"$X\"", "ls a$X", "ls a$@b", "ls ~+/x", "ls ~root"])
def test_text_that_only_the_shell_knows_is_reported(command):
    result = split_posix(command)
    assert (result.compound, result.variable, result.expands) == (False, True, False)


@pytest.mark.parametrize("command", ["ls *", "ls ?x", "ls [a]", "ls # y"])
def test_leading_wildcards_and_comments_are_reported(command):
    result = split_posix(command)
    assert (result.compound, result.variable, result.expands) == (False, False, True)


def test_plain_home_is_literal():
    assert not split_posix("ls ~ ~/x").variable


def test_operators_do_not_stick_to_the_word_before_them():
    assert split_posix("deploy apply&").words == ["deploy", "apply", "&"]


@pytest.mark.parametrize(
    ("command", "words", "compound", "variable"),
    [
        ('type "a b.txt"', ["type", "a b.txt"], False, False),
        ('echo "a & b"', ["echo", "a & b"], False, False),
        ("echo 'a & b'", ["echo", "'a", "&", "b'"], True, False),
        ("git s^tatus", ["git", "status"], False, False),
        ("echo a^&b", ["echo", "a&b"], False, False),
        ("echo %PATH%", ["echo", "%PATH%"], False, True),
        ("echo a^\nb", ["echo", "a\nb"], True, False),
        ('echo "a', ["echo", "a"], True, False),
    ],
)
def test_cmd_reading(command, words, compound, variable):
    result = split_cmd(command)
    assert (result.words, result.compound, result.variable) == (words, compound, variable)


def test_windows_considers_both_shells(monkeypatch):
    class WindowsOs:
        name = "nt"

    monkeypatch.setattr(shell_words, "os", WindowsOs)
    # cmd.exe does not treat the single quote as a quote, Git Bash does not treat the
    # double quote inside single quotes as one. Either way "x" would run.
    assert any(reading.compound for reading in shell_words.shell_readings("echo 'a & x'"))
    assert any(reading.compound for reading in shell_words.shell_readings("echo '\"' & x '\"'"))


@pytest.mark.skipif(os.name == "nt" or not shutil.which("bash"), reason="needs a native bash")
def test_words_match_bash_for_commands_reported_as_literal():
    samples = [
        "a 'b c' d", "a \"b $\" c", "a b\\ c", "a \"\\$X\" y", "a @{1} {x} {}", "a -x=--y", "a '' \"\"",
        "a \\-\\-b", "a ''--b", "a \"-\"-b", "a x=1 '~x' a~b", "a b{ c} }d", "a 'x'\"y\"z", "a %A% ^b !c",
        "a \\\n b", "a \"\\a\\\\\\\"\"",
    ]
    for sample in samples:
        reading = split_posix(sample)
        assert (reading.compound, reading.variable, reading.expands) == (False, False, False), sample
        script = "a() { printf '%s\\001' \"$@\"; }; " + sample
        output = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stdout
        assert output.split("\x01")[:-1] == reading.words[1:], sample
