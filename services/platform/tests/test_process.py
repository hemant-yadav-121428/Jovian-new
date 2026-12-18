import sys
from pathlib import Path

import pytest

from jovian.scanners.base import ScanContext
from jovian.scanners.process import ToolError, run_tool

# A tool that only writes its results when interrupted, like nuclei flushing its output file.
FLUSH_ON_SIGINT = """
import signal, sys, time
out = sys.argv[1]
def flush(*_):
    open(out, "w").write("partial results")
    sys.exit(130)
signal.signal(signal.SIGINT, flush)
time.sleep(60)
"""


def _ctx(tmp_path: Path) -> ScanContext:
    return ScanContext(scan_id="t", workspace=tmp_path, _progress=lambda *_: None, _is_cancelled=lambda: False)


def test_timeout_with_grace_lets_the_tool_write_its_results(tmp_path):
    out = tmp_path / "out.txt"
    with pytest.raises(ToolError, match="timed out"):
        run_tool([sys.executable, "-c", FLUSH_ON_SIGINT, str(out)], _ctx(tmp_path), timeout=1,
                 stop_grace_seconds=10, name="fake")
    assert out.read_text() == "partial results"


def test_timeout_without_grace_kills(tmp_path):
    out = tmp_path / "out.txt"
    with pytest.raises(ToolError, match="timed out"):
        run_tool([sys.executable, "-c", FLUSH_ON_SIGINT, str(out)], _ctx(tmp_path), timeout=1, name="fake")
    assert not out.exists()


def test_failure_reports_last_stderr_line(tmp_path):
    script = "import sys; sys.stderr.write('x\\n' * 100000 + 'the real error\\n'); sys.exit(3)"
    with pytest.raises(ToolError, match=r"exit 3\): the real error"):
        run_tool([sys.executable, "-c", script], _ctx(tmp_path), timeout=30, name="fake")
