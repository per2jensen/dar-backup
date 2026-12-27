import logging
import tempfile
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from dar_backup.command_runner import CommandRunner, CommandResult, sanitize_cmd
from dar_backup.util import parse_dar_stats
from io import StringIO
from unittest.mock import patch, MagicMock
from types import SimpleNamespace
import pytest

pytestmark = pytest.mark.component






def test_command_runner_executes_successfully():
    # Setup temporary log files
    main_log = tempfile.NamedTemporaryFile(delete=False)
    command_log = tempfile.NamedTemporaryFile(delete=False)

    logger = logging.getLogger("main_logger_test")
    command_logger = logging.getLogger("command_logger_test")
    logger.setLevel(logging.DEBUG)
    command_logger.setLevel(logging.DEBUG)

    main_handler = logging.FileHandler(main_log.name)
    command_handler = logging.FileHandler(command_log.name)

    logger.addHandler(main_handler)
    command_logger.addHandler(command_handler)

    # Run a simple echo command
    runner = CommandRunner(logger=logger, command_logger=command_logger)
    result = runner.run(["echo", "Hello, world!"])

    # Validate the result
    assert result.returncode == 0
    assert "Hello, world!" in result.stdout
    
    # Check that log files captured the output
    with open(command_log.name) as f:
        command_log_output = f.read()
        print("\n===== command log  ======\n", command_log_output)
        assert "Executing command: "in command_log_output
        assert "Hello, world!" in command_log_output

    with open(main_log.name) as f:
        main_log_output = f.read()
        print("\n===== main log  ======\n", main_log_output)
        assert "Executing command" in main_log_output

    # Clean up
    os.unlink(main_log.name)
    os.unlink(command_log.name)



def test_logger_fallback_creates_loggers_and_files(tmp_path):
    runner = CommandRunner()
    
    with patch("tempfile.NamedTemporaryFile") as mock_tmp:
        # Setup two temp files (main log, command log)
        main_log_path = tmp_path / "main.log"
        command_log_path = tmp_path / "command.log"
        
        mock_tmp.side_effect = [
            type("MockFile", (), {"name": str(main_log_path), "close": lambda self: None})(),
            type("MockFile", (), {"name": str(command_log_path), "close": lambda self: None})(),
        ]

        runner.logger_fallback()

        # Log something to both
        runner.logger.info("Testing main log")
        runner.command_logger.info("Testing command log")

        # Make sure log files were written to
        with open(main_log_path) as f:
            main_log_content = f.read()
        with open(command_log_path) as f:
            command_log_content = f.read()

        assert "Testing main log" in main_log_content
        assert "Testing command log" in command_log_content



def test_logger_fallback_raises_on_filehandler_failure():
    runner = CommandRunner()

    with patch("tempfile.NamedTemporaryFile", side_effect=IOError("tempfile fail")):
        with pytest.raises(IOError, match="tempfile fail"):
            runner.logger_fallback()



def test_logger_fallback_logger_names():
    runner = CommandRunner()
    runner.logger_fallback()

    assert runner.logger.name == "command_runner_fallback_main_logger"
    assert runner.command_logger.name == "command_runner_fallback_command_logger"




def test_logger_fallback_warns_to_stderr():
    runner = CommandRunner.__new__(CommandRunner)  # bypass __init__

    with patch("sys.stderr", new_callable=StringIO) as mock_stderr:
        runner.logger_fallback()

        output = mock_stderr.getvalue()
        assert "[WARN] Using fallback loggers:" in output

        # Match and verify both log file paths
        match = re.search(r"Main log: (.+)\n  Command log: (.+)", output)
        assert match, "Expected log file paths not found in stderr"
        main_log_path = match.group(1)
        command_log_path = match.group(2)

        # Confirm those files actually exist
        assert tempfile.gettempdir() in main_log_path
        assert tempfile.gettempdir() in command_log_path



def test_command_runner_fallback_logger(monkeypatch):
    runner = CommandRunner(logger=None, command_logger=None)
    assert runner.logger is not None
    assert runner.command_logger is not None




def test_command_runner_captures_all_outputs():
    runner = CommandRunner()

    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.py') as f:
        f.write("import sys\nprint('hello stdout')\nprint('oops stderr', file=sys.stderr)\nexit(2)\n")
        script_path = f.name

    try:
        result = runner.run(['python3', script_path], check=False)

        assert isinstance(result, CommandResult)
        assert result.returncode == 2
        assert "hello stdout" in result.stdout
        assert "oops stderr" in result.stderr
        assert result.stack is None
    finally:
        os.remove(script_path)



def test_command_runner_stacktrace_on_failure():
    runner = CommandRunner()

    # Induce a subprocess failure via invalid command to trigger exception
    result = runner.run(['nonexistent-command'], check=False)

    assert isinstance(result, CommandResult)
    assert result.returncode == -1
    assert "No such file or directory" in result.stderr or result.stdout
    assert result.stack is not None
    assert "Traceback" in result.stack


def _make_loggers(tmp_path):
    main_log = tmp_path / "main.log"
    command_log = tmp_path / "command.log"
    logger = logging.getLogger(f"main_logger_{tmp_path}")
    command_logger = logging.getLogger(f"command_logger_{tmp_path}")
    logger.setLevel(logging.DEBUG)
    command_logger.setLevel(logging.DEBUG)
    logger.addHandler(logging.FileHandler(main_log))
    command_logger.addHandler(logging.FileHandler(command_log))
    return logger, command_logger, str(command_log)


def test_command_runner_truncates_stdout_and_sets_note(tmp_path):
    logger, command_logger, command_log_path = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    script = "print('x' * 1024)"
    result = runner.run(["python3", "-c", script], capture_output_limit_bytes=100)

    assert result.returncode == 0
    assert len(result.stdout) == 100
    assert result.note == "stdout truncated"

    with open(command_log_path) as f:
        log_contents = f.read()
    assert "x" in log_contents


def test_command_runner_truncates_stderr_and_sets_note(tmp_path):
    logger, command_logger, command_log_path = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.py') as f:
        f.write("import sys\nsys.stderr.write('y' * 1024)\n")
        script_path = f.name

    try:
        result = runner.run(["python3", script_path], capture_output_limit_bytes=100)

        assert result.returncode == 0
        assert len(result.stderr) == 100
        assert result.note == "stderr truncated"

        with open(command_log_path) as f:
            log_contents = f.read()
        assert "y" in log_contents
    finally:
        os.remove(script_path)


def test_command_runner_capture_output_zero_still_logs(tmp_path):
    logger, command_logger, command_log_path = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["echo", "hello"], capture_output_limit_bytes=0)

    assert result.returncode == 0
    assert result.stdout == ""
    assert result.note == "stdout truncated"

    with open(command_log_path) as f:
        log_contents = f.read()
    assert "hello" in log_contents


def test_command_runner_default_limit_zero_suppresses_stdout_and_stderr(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(
        logger=logger,
        command_logger=command_logger,
        default_capture_limit_bytes=0
    )

    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.py') as f:
        f.write("import sys\nprint('hello stdout')\nprint('hello stderr', file=sys.stderr)\n")
        script_path = f.name

    try:
        result = runner.run(["python3", script_path])

        assert result.returncode == 0
        assert result.stdout == ""
        assert result.stderr == ""
        assert result.note == "stdout truncated, stderr truncated"
    finally:
        os.remove(script_path)


def test_command_runner_default_limit_captures_stdout_and_stderr(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(
        logger=logger,
        command_logger=command_logger,
        default_capture_limit_bytes=1024
    )

    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.py') as f:
        f.write("import sys\nprint('hello stdout')\nprint('hello stderr', file=sys.stderr)\n")
        script_path = f.name

    try:
        result = runner.run(["python3", script_path])

        assert result.returncode == 0
        assert "hello stdout" in result.stdout
        assert "hello stderr" in result.stderr
        assert result.note is None
    finally:
        os.remove(script_path)


def test_command_runner_default_limit_captures_when_log_output_false(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(
        logger=logger,
        command_logger=command_logger,
        default_capture_limit_bytes=1024
    )

    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.py') as f:
        f.write("import sys\nprint('quiet stdout')\nprint('quiet stderr', file=sys.stderr)\n")
        script_path = f.name

    try:
        result = runner.run(["python3", script_path], log_output=False)

        assert result.returncode == 0
        assert "quiet stdout" in result.stdout
        assert "quiet stderr" in result.stderr
        assert result.note is None
    finally:
        os.remove(script_path)


def test_command_runner_log_output_false_still_captures(tmp_path):
    logger, command_logger, command_log_path = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["echo", "quiet"], log_output=False)

    assert result.returncode == 0
    assert "quiet" in result.stdout

    with open(command_log_path) as f:
        log_contents = f.read()
    assert log_contents.count("quiet") == 1


def test_command_runner_capture_output_false_still_logs(tmp_path):
    logger, command_logger, command_log_path = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["echo", "logme"], capture_output=False)

    assert result.returncode == 0
    assert result.stdout == ""
    assert result.stderr == ""

    with open(command_log_path) as f:
        log_contents = f.read()
    assert "logme" in log_contents


def test_command_runner_negative_limit_unlimited(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    script = "print('z' * 1024)"
    result = runner.run(["python3", "-c", script], capture_output_limit_bytes=-1)

    assert result.returncode == 0
    assert len(result.stdout) == 1025
    assert result.note is None


def test_command_runner_truncates_stdout_and_stderr_sets_note(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.py') as f:
        f.write("import sys\nprint('a' * 200)\nsys.stderr.write('b' * 200)\n")
        script_path = f.name

    try:
        result = runner.run(["python3", script_path], capture_output_limit_bytes=50)
        assert result.returncode == 0
        assert len(result.stdout) == 50
        assert len(result.stderr) == 50
        assert result.note == "stdout truncated, stderr truncated"
    finally:
        os.remove(script_path)


def test_command_runner_uses_default_capture_limit(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(
        logger=logger,
        command_logger=command_logger,
        default_capture_limit_bytes=10
    )

    result = runner.run(["python3", "-c", "print('c' * 50)"])
    assert result.returncode == 0
    assert len(result.stdout) == 10
    assert result.note == "stdout truncated"


def test_command_runner_unsafe_arg_returns_error(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["echo", "bad;rm -rf /"])
    assert result.returncode == -1
    assert "Unsafe argument detected" in result.stderr


# ---------------------------------------------------------------------------
# sanitize_cmd — dangerous control characters
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_char,label", [
    ("\r", "carriage-return"),
    ("\x00", "null-byte"),
])
def test_sanitize_cmd_rejects_control_characters(bad_char, label):
    """
    \\r enables terminal-overwrite attacks; \\x00 truncates strings in C-based
    programs. Both must be rejected by sanitize_cmd regardless of surrounding text.
    """
    with pytest.raises(ValueError, match="Unsafe argument detected"):
        sanitize_cmd(["echo", f"hello{bad_char}world"])


@pytest.mark.parametrize("safe_arg", [
    "hello",
    "/tmp/backup_dir",
    "example_FULL_2024-01-01",
    "--config-file",
])
def test_sanitize_cmd_accepts_safe_args(safe_arg):
    """Ordinary arguments used in real dar-backup invocations must be accepted."""
    result = sanitize_cmd(["dar-backup", safe_arg])
    assert result == ["dar-backup", safe_arg]


def test_sanitize_cmd_non_list_raises_type_error():
    """A non-list cmd is a type mistake, not a value/content problem — TypeError."""
    with pytest.raises(TypeError, match="Command must be a list of strings"):
        sanitize_cmd("echo hello")  # type: ignore[arg-type]


def test_sanitize_cmd_non_string_element_raises_type_error():
    """A non-string element is a type mistake, not a value/content problem — TypeError."""
    with pytest.raises(TypeError, match="Invalid argument type"):
        sanitize_cmd(["echo", 123])  # type: ignore[list-item]


def test_command_runner_log_output_false_logs_only_command_line(tmp_path):
    logger, command_logger, command_log_path = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["python3", "-c", "print('out')"], log_output=False)
    assert result.returncode == 0
    assert "out" in result.stdout

    with open(command_log_path) as f:
        lines = f.read().splitlines()
    assert len(lines) == 1
    assert "Executing command:" in lines[0]


def test_command_runner_check_true_nonzero_returns_stack(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["/bin/false"], check=True)

    assert result.returncode != 0
    assert isinstance(result.stack, str)
    assert result.stack
    assert "run" in result.stack


def test_command_runner_text_false_returns_bytes(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.py') as f:
        f.write("import sys\n")
        f.write("sys.stdout.buffer.write(b'abc')\n")
        f.write("sys.stderr.buffer.write(b'def')\n")
        script_path = f.name

    try:
        result = runner.run(["python3", script_path], text=False)
    finally:
        os.remove(script_path)

    assert result.returncode == 0
    assert result.stdout == b"abc"
    assert result.stderr == b"def"


def test_command_runner_binary_truncates_with_limit(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.py') as f:
        f.write("import sys\n")
        f.write("data = b'\\x00\\xff\\x80abc'\n")
        f.write("sys.stdout.buffer.write(data)\n")
        f.write("sys.stderr.buffer.write(data)\n")
        f.write("sys.stdout.buffer.flush()\n")
        f.write("sys.stderr.buffer.flush()\n")
        script_path = f.name

    try:
        result = runner.run(
            ["python3", script_path],
            text=False,
            capture_output_limit_bytes=2
        )
    finally:
        os.remove(script_path)

    assert result.returncode == 0
    assert result.stdout == b"\x00\xff"
    assert result.stderr == b"\x00\xff"
    assert result.note == "stdout truncated, stderr truncated"


def test_command_runner_binary_log_output_false_captures(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.py') as f:
        f.write("import sys\n")
        f.write("data = b'\\x00\\xff\\x80abc'\n")
        f.write("sys.stdout.buffer.write(data)\n")
        f.write("sys.stderr.buffer.write(data)\n")
        f.write("sys.stdout.buffer.flush()\n")
        f.write("sys.stderr.buffer.flush()\n")
        script_path = f.name

    try:
        result = runner.run(["python3", script_path], text=False, log_output=False)
    finally:
        os.remove(script_path)

    assert result.returncode == 0
    assert result.stdout == b"\x00\xff\x80abc"
    assert result.stderr == b"\x00\xff\x80abc"
    assert result.note is None


def test_command_runner_binary_default_limit_truncates(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(
        logger=logger,
        command_logger=command_logger,
        default_capture_limit_bytes=2
    )

    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.py') as f:
        f.write("import sys\n")
        f.write("data = b'\\x00\\xff\\x80abc'\n")
        f.write("sys.stdout.buffer.write(data)\n")
        f.write("sys.stderr.buffer.write(data)\n")
        f.write("sys.stdout.buffer.flush()\n")
        f.write("sys.stderr.buffer.flush()\n")
        script_path = f.name

    try:
        result = runner.run(["python3", script_path], text=False)
    finally:
        os.remove(script_path)

    assert result.returncode == 0
    assert result.stdout == b"\x00\xff"
    assert result.stderr == b"\x00\xff"
    assert result.note == "stdout truncated, stderr truncated"


def test_command_runner_non_list_cmd_returns_error(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run("echo")

    assert result.returncode == -1
    assert "Command must be a list of strings" in result.stderr


def test_command_runner_invalid_arg_type_returns_error(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["echo", 123])

    assert result.returncode == -1
    assert "Invalid argument type" in result.stderr


def test_command_runner_timeout_returns_error(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    class FakeProcess:
        def __init__(self):
            import io
            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"")

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired(cmd="echo", timeout=timeout)

        def kill(self):
            return None

    with patch("dar_backup.command_runner.subprocess.Popen", return_value=FakeProcess()), \
         patch.object(runner, "logger") as mock_logger:
        result = runner.run(["echo", "hello"], timeout=0.01)

    assert result.returncode == -1
    assert mock_logger.exception.called


def test_command_runner_negative_timeout_disables_timeout(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    class FakeProcess:
        def __init__(self):
            import io
            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"")
            self.timeout_used = "unset"
            self.returncode = 0

        def wait(self, timeout=None):
            self.timeout_used = timeout
            return None

        def kill(self):
            return None

    fake_process = FakeProcess()
    with patch("dar_backup.command_runner.subprocess.Popen", return_value=fake_process):
        result = runner.run(["echo", "hello"], timeout=-1)

    assert result.returncode == 0
    assert fake_process.timeout_used is None


def test_command_runner_popen_failure_returns_error(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    with patch("dar_backup.command_runner.subprocess.Popen", side_effect=OSError("boom")):
        result = runner.run(["echo", "fail"])

    assert result.returncode == -1
    assert "boom" in result.stderr
    assert result.stack is not None


def test_command_runner_capture_and_log_output_disabled(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    class FakeProcess:
        def __init__(self):
            self.returncode = 0
            self.stdout = None
            self.stderr = None

        def wait(self, timeout=None):
            return None

    with patch("dar_backup.command_runner.subprocess.Popen", return_value=FakeProcess()) as mock_popen:
        result = runner.run(["echo", "ok"], capture_output=False, log_output=False)

    assert result.returncode == 0
    assert result.stdout == ""
    assert result.stderr == ""
    called_kwargs = mock_popen.call_args.kwargs
    assert called_kwargs["stdout"] is None
    assert called_kwargs["stderr"] is None


def test_command_runner_cwd_and_stdin_passed(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    class FakeProcess:
        def __init__(self):
            self.returncode = 0
            self.stdout = None
            self.stderr = None

        def wait(self, timeout=None):
            return None

    with patch("dar_backup.command_runner.subprocess.Popen", return_value=FakeProcess()) as mock_popen:
        result = runner.run(
            ["echo", "ok"],
            capture_output=False,
            log_output=False,
            cwd=str(tmp_path),
            stdin=subprocess.PIPE,
        )

    assert result.returncode == 0
    called_kwargs = mock_popen.call_args.kwargs
    assert called_kwargs["cwd"] == str(tmp_path)
    assert called_kwargs["stdin"] == subprocess.PIPE


def test_command_runner_text_false_does_not_log_binary(tmp_path):
    logger, command_logger, command_log_path = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.py') as f:
        f.write("import sys\n")
        f.write("sys.stdout.buffer.write(b'abc')\n")
        f.write("sys.stderr.buffer.write(b'def')\n")
        script_path = f.name

    try:
        result = runner.run(["python3", script_path], text=False)
    finally:
        os.remove(script_path)

    assert result.returncode == 0
    with open(command_log_path) as f:
        log_contents = f.read()
    assert "abc" not in log_contents
    assert "def" not in log_contents


def test_command_runner_sanitize_failure_note_includes_command(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["echo", "bad;rm"])

    assert result.returncode == -1
    assert "Sanitizing failed: command: echo bad;rm" in result.note


def test_command_runner_non_list_cmd_note_includes_command(tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run("echo")

    assert result.returncode == -1
    assert "Sanitizing failed: command: echo" in result.note


def test_command_runner_restores_tty_attrs(monkeypatch, tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    fake_file = MagicMock()
    fake_file.fileno.return_value = 3

    fake_termios = SimpleNamespace(
        tcgetattr=MagicMock(return_value=["attrs"]),
        tcsetattr=MagicMock(),
        TCSADRAIN=0,
    )

    monkeypatch.setattr("dar_backup.command_runner.termios", fake_termios)
    original_exists = os.path.exists
    original_open = open

    def fake_exists(path):
        if path == "/dev/tty":
            return True
        return original_exists(path)

    def fake_open(path, *args, **kwargs):
        if path == "/dev/tty":
            return fake_file
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr("dar_backup.command_runner.os.path.exists", fake_exists)
    monkeypatch.setattr("builtins.open", fake_open)

    result = runner.run(["echo", "ok"])

    assert result.returncode == 0
    fake_termios.tcsetattr.assert_called_once_with(3, fake_termios.TCSADRAIN, ["attrs"])
    fake_file.close.assert_called_once()


def test_command_runner_termios_none_skips_tty(monkeypatch, tmp_path):
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    monkeypatch.setattr("dar_backup.command_runner.termios", None)

    result = runner.run(["echo", "ok"])

    assert result.returncode == 0
    assert "ok" in result.stdout


def test_command_runner_tty_open_failure_does_not_crash(monkeypatch, tmp_path):
    """
    A failure while saving terminal attributes (e.g. /dev/tty cannot be opened) must not
    crash the command, and must be logged at debug level — mirroring the logged restore-path
    failure handler for the same tty state.
    """
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    fake_termios = SimpleNamespace(
        tcgetattr=MagicMock(return_value=["attrs"]),
        tcsetattr=MagicMock(),
        TCSADRAIN=0,
    )
    monkeypatch.setattr("dar_backup.command_runner.termios", fake_termios)

    def fake_exists(path):
        return path == "/dev/tty"

    def fake_open(*_args, **_kwargs):
        raise OSError("no tty")

    monkeypatch.setattr("dar_backup.command_runner.os.path.exists", fake_exists)
    monkeypatch.setattr("builtins.open", fake_open)

    with patch.object(runner, "logger") as mock_logger:
        result = runner.run(["echo", "ok"])

    assert result.returncode == 0
    debug_calls = [str(c) for c in mock_logger.debug.call_args_list]
    assert any("Failed to save terminal attributes" in c for c in debug_calls), (
        f"expected a debug log naming the tty-attribute save failure; got: {debug_calls}"
    )


def test_command_runner_wait_exception_returns_error(tmp_path):
    """
    Any exception other than TimeoutExpired/KeyboardInterrupt raised by process.wait()
    must still kill the child process, matching the TimeoutExpired/KeyboardInterrupt
    handlers — otherwise the child is left running, never reaped.
    """
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    class FakeProcess:
        def __init__(self):
            import io




            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"")
            self.kill_call_count = 0

        def wait(self, timeout=None):
            raise RuntimeError("wait failed")

        def kill(self):
            self.kill_call_count += 1

    fake_process = FakeProcess()
    with patch("dar_backup.command_runner.subprocess.Popen", return_value=fake_process), \
         patch.object(runner, "logger") as mock_logger:
        result = runner.run(["echo", "ok"])

    assert result.returncode == -1
    assert result.stack is not None
    assert fake_process.kill_call_count == 1, "process.kill() must be called on generic exception"
    assert mock_logger.exception.called


def test_command_result_str_handles_binary():
    result = CommandResult(0, b"abc", b"def")

    text = str(result)

    assert "<3 bytes of binary data>" in text


def test_command_runner_real_timeout_kills_process(tmp_path):
    """
    A real subprocess that would run for 60 s is killed when a 2 s timeout
    fires.  The call must return promptly (well under 60 s) with returncode=-1.

    This exercises command_runner.py lines 318-327: the actual process.kill()
    path, not just the mock-based TimeoutExpired path tested above.
    """
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    start = time.monotonic()
    result = runner.run(["sleep", "60"], timeout=2)
    elapsed = time.monotonic() - start

    assert result.returncode == -1
    assert elapsed < 15, f"Expected timeout ~2 s, took {elapsed:.1f} s"


def test_command_runner_timeout_kills_descendant_process_group(
    tmp_path: Path,
) -> None:
    """Kill an entire descendant process tree when a command times out.

    The goal is to prove that a timeout does not merely terminate the direct
    child while leaving grandchildren alive and holding the output pipes open.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If the timeout returns late or leaves the grandchild alive.
    """
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)
    pid_file = tmp_path / "grandchild.pid"
    script_path = tmp_path / "spawn_and_sleep.py"
    script_path.write_text(
        "import pathlib, subprocess, sys, time\n"
        f"pid_file = {str(pid_file)!r}\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "pathlib.Path(pid_file).write_text(str(child.pid))\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )

    start = time.monotonic()
    result = runner.run([sys.executable, str(script_path)], timeout=2)
    elapsed = time.monotonic() - start

    assert result.returncode == -1
    assert elapsed < 15, f"Expected timeout ~2 s, took {elapsed:.1f} s"

    grandchild_pid = int(pid_file.read_text(encoding="utf-8"))
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(grandchild_pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)

    pytest.fail(f"grandchild process {grandchild_pid} survived the timeout")


def test_stream_command_timeout_kills_descendant_process_group(
    tmp_path: Path,
) -> None:
    """Kill streaming-command descendants when the stream times out.

    The goal is to prove that ``stream_command`` has the same process-group
    guarantee as ``run``, preventing DAR listing failures from leaving children
    alive and holding pipes open.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If the streaming timeout leaves the grandchild alive.
    """
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)
    pid_file = tmp_path / "stream-grandchild.pid"
    script_path = tmp_path / "spawn_stream_child.py"
    script_path.write_text(
        "import pathlib, subprocess, sys, time\n"
        f"pid_file = {str(pid_file)!r}\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "pathlib.Path(pid_file).write_text(str(child.pid))\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )

    start = time.monotonic()
    result = runner.stream_command(
        [sys.executable, str(script_path)],
        lambda _line: None,
        timeout=2,
    )
    elapsed = time.monotonic() - start

    assert result.returncode == -1
    assert elapsed < 15, f"Expected timeout ~2 s, took {elapsed:.1f} s"

    grandchild_pid = int(pid_file.read_text(encoding="utf-8"))
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(grandchild_pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)

    pytest.fail(f"streamed grandchild process {grandchild_pid} survived the timeout")


def test_command_runner_completes_within_generous_timeout(tmp_path):
    """A fast command completes successfully when the timeout is generous."""
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["echo", "hello"], timeout=30)

    assert result.returncode == 0
    assert "hello" in result.stdout


def test_command_runner_sets_lc_all_c(tmp_path):
    """
    CommandRunner always passes LC_ALL=C to subprocesses, regardless of the
    caller's environment.  LC_ALL=C is always available on every Linux system
    and ensures consistent output from locale-sensitive programs like dar.
    """
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["printenv", "LC_ALL"], timeout=10)

    assert result.returncode == 0
    assert result.stdout.strip() == "C"


def test_tail_assembles_line_split_at_chunk_boundary(tmp_path):
    """
    A line whose bytes straddle the 1 KiB read boundary must appear in
    stdout_tail as one complete entry so that parse_dar_stats can match it.

    The ControlledStream returns two specific chunks that place 'i' of 'inode'
    as the very last byte of the first 1024-byte read:

        chunk 1 (1024 bytes): b'x' * 1016 + b'\\n 6553 i'
        chunk 2  (14 bytes):  b'node(s) saved\\n'

    Without the partial-line buffer stream_output would append ' 6553 i' and
    'node(s) saved' as separate tail entries — the regex cannot span them.
    With the fix both fragments are joined before insertion.
    """
    class ControlledStream:
        """Yields pre-defined byte chunks, ignoring the requested read size."""
        def __init__(self, chunks: list) -> None:
            self._chunks = iter(chunks)
        def read(self, n: int) -> bytes:
            return next(self._chunks, b"")
        def close(self) -> None:
            pass

    class FakeProcess:
        returncode = 0
        pid = None
        def __init__(self) -> None:
            self.stdout = ControlledStream([
                b"x" * 1016 + b"\n 6553 i",  # 1024 bytes; 'i' is the last byte
                b"node(s) saved\n",            # completes the word across the boundary
                b"",
            ])
            self.stderr = ControlledStream([b""])
        def wait(self, timeout=None) -> None:
            pass

    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    with patch("dar_backup.command_runner.subprocess.Popen", return_value=FakeProcess()):
        result = runner.run(["echo", "ignored"])

    assert " 6553 inode(s) saved" in result.stdout_tail, (
        "Complete line must be assembled across the chunk boundary"
    )
    stats = parse_dar_stats(result.stdout_tail)
    assert stats["inodes_saved"] == 6553, (
        "parse_dar_stats must extract the count from the assembled line"
    )


def test_command_runner_utf8_split_at_chunk_boundary_preserves_character(
    tmp_path: Path,
) -> None:
    """Incremental decoding must preserve a multibyte character across reads.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    script = tmp_path / "split_utf8.py"
    script.write_text(
        "import os\n"
        "os.write(1, b'x' * 1023 + 'æ\\n'.encode('utf-8'))\n"
        "os.write(2, b'y' * 1023 + 'ø\\n'.encode('utf-8'))\n",
        encoding="utf-8",
    )
    logger, command_logger, command_log_path = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["python3", str(script)])

    assert result.returncode == 0
    assert result.stdout == ("x" * 1023) + "æ\n"
    assert result.stderr == ("y" * 1023) + "ø\n"
    assert result.stdout_tail.endswith("æ")
    assert result.stderr_tail.endswith("ø")
    log_text = Path(command_log_path).read_text(encoding="utf-8")
    assert "�" not in log_text
    assert "æ" in log_text
    assert "ø" in log_text


def test_command_runner_invalid_utf8_replaces_bad_byte_without_failure(
    tmp_path: Path,
) -> None:
    """Invalid command output must remain recoverable and visibly replaced.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    script = tmp_path / "invalid_utf8.py"
    script.write_text(
        "import os\n"
        "os.write(1, b'valid-before-\\xff-valid-after\\n')\n",
        encoding="utf-8",
    )
    logger, command_logger, command_log_path = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["python3", str(script)])

    assert result.returncode == 0
    assert result.stdout == "valid-before-�-valid-after\n"
    assert result.stdout_tail == "valid-before-�-valid-after"
    assert "valid-before-�-valid-after" in Path(command_log_path).read_text(
        encoding="utf-8"
    )


def test_command_runner_overrides_caller_locale(tmp_path, monkeypatch):
    """
    Even when the caller's process has a non-C locale, subprocesses spawned
    by CommandRunner always receive LC_ALL=C.
    """
    monkeypatch.setenv("LC_ALL", "da_DK.UTF-8")
    monkeypatch.setenv("LANG", "da_DK.UTF-8")

    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.run(["printenv", "LC_ALL"], timeout=10)

    assert result.returncode == 0
    assert result.stdout.strip() == "C"


# ---------------------------------------------------------------------------
# stream_command tests
# ---------------------------------------------------------------------------

def test_stream_command_delivers_lines_to_callback(tmp_path):
    """stream_command calls the callback once per stdout line."""
    # Use a script file: passing newlines in args is blocked by is_safe_arg.
    script = tmp_path / "emit.py"
    script.write_text("print('line1')\nprint('line2')\nprint('line3')\n")

    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    received: list = []
    result = runner.stream_command(
        ["python3", str(script)],
        lambda line: received.append(line),
        timeout=10,
    )

    assert result.returncode == 0
    assert result.stdout == ""          # stdout is never accumulated
    assert received == ["line1", "line2", "line3"]


def test_stream_command_nonzero_returncode_reflected(tmp_path):
    """A failing command produces returncode != 0; no exception is raised."""
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.stream_command(["false"], lambda _: None, timeout=10)

    assert result.returncode != 0


def test_stream_command_stderr_captured(tmp_path):
    """stderr output is captured and returned in CommandResult.stderr."""
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.stream_command(
        ["bash", "-c", "echo error-output >&2; exit 1"],
        lambda _: None,
        timeout=10,
    )

    assert result.returncode != 0
    assert "error-output" in result.stderr


def test_stream_command_stderr_utf8_split_preserves_character(tmp_path: Path) -> None:
    """Streaming stderr logging must preserve UTF-8 split across pipe reads.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    script = tmp_path / "stream_split_utf8.py"
    script.write_text(
        "import os\n"
        "os.write(2, b'z' * 1023 + 'å\\n'.encode('utf-8'))\n",
        encoding="utf-8",
    )
    logger, command_logger, command_log_path = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)

    result = runner.stream_command(["python3", str(script)], lambda _line: None)

    assert result.returncode == 0
    assert result.stderr == ("z" * 1023) + "å\n"
    log_text = Path(command_log_path).read_text(encoding="utf-8")
    assert "�" not in log_text
    assert "å" in log_text


def test_run_inherits_only_explicitly_passed_descriptor(tmp_path: Path) -> None:
    """A descriptor is closed by default and inherited only through pass_fds."""
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)
    directory_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    descriptor_path = f"/proc/self/fd/{directory_fd}"
    try:
        closed_result = runner.run(["test", "-d", descriptor_path])
        inherited_result = runner.run(
            ["test", "-d", descriptor_path],
            pass_fds=(directory_fd,),
        )
    finally:
        os.close(directory_fd)

    assert closed_result.returncode != 0
    assert inherited_result.returncode == 0


def test_run_rejects_closed_pass_descriptor(tmp_path: Path) -> None:
    """A closed descriptor fails validation before a child process is started."""
    logger, command_logger, _ = _make_loggers(tmp_path)
    runner = CommandRunner(logger=logger, command_logger=command_logger)
    directory_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    os.close(directory_fd)

    result = runner.run(["true"], pass_fds=(directory_fd,))

    assert result.returncode == -1
    assert "closed or invalid descriptor" in result.stderr
