from __future__ import annotations

import fcntl
import os
import re
import subprocess
from contextlib import contextmanager
from pathlib import Path


_batch_lock_fd = ()


@contextmanager
def batch_lock(batch_dir: Path):
    global _batch_lock_fd
    with (batch_dir / ".run.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError(f"Batch is already running: {batch_dir}") from error
        _batch_lock_fd = (lock.fileno(),)
        try:
            yield
        finally:
            _batch_lock_fd = ()


def command(args, cwd: Path, log: Path, timeout: int, env=None) -> None:
    try:
        with log.open("w") as output:
            subprocess.run(
                args, cwd=cwd, stdout=output, stderr=subprocess.STDOUT,
                check=True, timeout=timeout, env=env, pass_fds=_batch_lock_fd,
            )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"VCS wall timeout after {timeout}s. See {log}") from error
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f"VCS exited with status {error.returncode}. See {log}") from error


def retirement_monitor(workspace: Path, dut: str) -> list[str]:
    if os.environ.get("PRECOV_CONVERGENCE") != "1":
        return []
    return ["+define+CONVERGENCE_CASCADE", str(workspace / "dv/vcs/retire" / f"{dut}.sv")]


def simulation(args, cwd: Path, log: Path, timeout: int, env=None) -> None:
    if os.environ.get("PRECOV_CONVERGENCE_RUN"):
        workspace = Path(__file__).resolve().parents[3]
        limit = int(os.environ.get("PRECOV_SIMV_WALL_SECONDS", "180"))
        if limit <= 0:
            raise ValueError("PRECOV_SIMV_WALL_SECONDS must be positive")
        args = ["python3", workspace / "dv/convergence/receipt.py", "measure", cwd, *args]
        timeout = limit + 20
    command(args, cwd, log, timeout, env)


def read_signatures(log: Path) -> tuple[list[int], list[int | None]]:
    integer = []
    floating = []
    stopped = False
    for line in log.read_text(errors="replace").splitlines():
        line = line.strip()
        if line == "PRECOV_STOP":
            if stopped:
                raise RuntimeError(f"Duplicate stop signal. See {log}")
            stopped = True
        elif line.startswith(("PRECOV_DUMP", "PRECOV_FP_DUMP")):
            match = re.fullmatch(r"(PRECOV_DUMP|PRECOV_FP_DUMP) ([0-9a-fA-FxXzZ]{16})", line)
            if stopped or match is None:
                raise RuntimeError(f"Invalid register dump. See {log}")
            bits = match[2]
            if match[1] == "PRECOV_FP_DUMP":
                floating.append(None if re.search(r"[xXzZ]", bits) else int(bits, 16))
            elif floating or re.search(r"[xXzZ]", bits):
                raise RuntimeError(f"Invalid integer register dump. See {log}")
            else:
                integer.append(int(bits, 16))
    if not stopped or not integer:
        raise RuntimeError(f"Simulation did not complete the register dump and stop protocol. See {log}")
    return integer, floating


def read_signature(log: Path, *, with_fp=False):
    signatures = read_signatures(log)
    return signatures if with_fp else signatures[0]
