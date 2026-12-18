"""Running external scanner binaries with timeout and cancellation."""
import os
import signal
import subprocess
import tempfile
import time

from jovian.scanners.base import ScanContext


class ToolError(RuntimeError):
    pass


def run_tool(
    cmd: list[str],
    ctx: ScanContext,
    *,
    timeout: float,
    ok_codes: tuple[int, ...] = (0,),
    env: dict[str, str] | None = None,
    name: str | None = None,
    stop_grace_seconds: float = 0,
) -> None:
    """Run ``cmd``; stop it if the scan is cancelled or ``timeout`` passes.

    With ``stop_grace_seconds`` the tool first gets SIGINT and that long to exit on its own, so
    tools that buffer their output file (nuclei) write what they found before being killed.
    stderr goes to a temporary file: a pipe nobody reads fills up and stalls a chatty tool.
    """
    label = name or os.path.basename(cmd[0])
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as err:
        proc = subprocess.Popen(  # noqa: S603 — fixed argv built by the scanner, never a shell
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=err,
            env={**os.environ, **(env or {})},
        )
        deadline = time.monotonic() + timeout
        try:
            while proc.poll() is None:
                if time.monotonic() > deadline:
                    raise ToolError(f"{label} timed out after {int(timeout)}s")
                ctx.check_cancelled()
                time.sleep(0.5)
        finally:
            if proc.poll() is None:
                _stop(proc, stop_grace_seconds)
        err.seek(0)
        stderr = err.read()
    if proc.returncode not in ok_codes:
        lines = [ln for ln in stderr.strip().splitlines() if ln.strip()]
        raise ToolError(f"{label} failed (exit {proc.returncode}): {lines[-1] if lines else 'no output'}")


def _stop(proc: subprocess.Popen, grace: float) -> None:
    if grace > 0:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=grace)
            return
        except subprocess.TimeoutExpired:
            pass
    proc.kill()
    proc.wait()
