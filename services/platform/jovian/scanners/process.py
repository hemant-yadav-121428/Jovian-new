"""Running external scanner binaries with timeout and cancellation."""
import os
import subprocess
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
) -> None:
    """Run ``cmd``; kill it if the scan is cancelled or ``timeout`` passes."""
    label = name or os.path.basename(cmd[0])
    proc = subprocess.Popen(  # noqa: S603 — fixed argv built by the scanner, never a shell
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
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
            proc.kill()
            proc.wait()
    stderr = proc.stderr.read() if proc.stderr else ""
    if proc.returncode not in ok_codes:
        lines = [ln for ln in stderr.strip().splitlines() if ln.strip()]
        raise ToolError(f"{label} failed (exit {proc.returncode}): {lines[-1] if lines else 'no output'}")
