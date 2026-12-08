import os
import struct
from pathlib import Path

from .elf import load_segments
from .coverage import compile_flags, runtime_flags
from .native_vcs import command, read_signature, retirement_monitor, simulation

BOOT_ADDR = 0x10000
REG_DUMP_ADDR = 0x7FF00
STOP_ADDR = 0x7FF10
XLEN = 64
_PAT_WINDOW = 0x40000


def _write_patterns(elf: Path, run_dir: Path) -> None:
    entry, segments = load_segments(elf)
    if entry != BOOT_ADDR or any(
        not BOOT_ADDR <= addr < addr + len(payload) <= _PAT_WINDOW
        for addr, payload in segments
    ):
        raise ValueError("C910 ELF must start at 0x10000 and fit in its instruction PAT window")
    image = bytearray(2 * _PAT_WINDOW)
    struct.pack_into("<II", image, 0, 0x00010FB7, 0x000F8067)
    for addr, payload in segments:
        image[addr:addr + len(payload)] = payload

    for base, filename in ((0, "inst.pat"), (_PAT_WINDOW, "data.pat")):
        with (run_dir / filename).open("w") as pattern:
            for offset in range(base, base + _PAT_WINDOW, 4):
                pattern.write(image[offset:offset + 4].hex() + "\n")


def build(workspace: Path, build_dir: Path, *, coverage=False) -> Path:
    dut = workspace / "openc910"
    (build_dir / "logical").symlink_to(dut / "smart_run/logical", target_is_directory=True)
    work_dir = build_dir / "build"
    work_dir.mkdir()
    monitor = Path(__file__).with_name("c910_monitor.sv")
    simv = work_dir / "simv"
    command([
        os.environ.get("VCS", "vcs"), "-sverilog", "-full64", "+nospecify", "+notimingchecks",
        *compile_flags(build_dir, coverage, "tb.x_soc"),
        "-timescale=1ns/100fs", "+define+no_warning+TSMC_NO_WARNING+NO_DUMP",
        "-f", "../logical/filelists/sim.fl", "-top", "tb", "-top", "precov_c910_monitor",
        "-o", simv, monitor, *retirement_monitor(workspace, "c910"),
    ], work_dir, build_dir / "build.log", 600, dict(os.environ, CODE_BASE_PATH=str(dut / "C910_RTL_FACTORY")))
    return simv


def simulate(simv: Path, elf: Path, case_dir: Path, max_cycles: int, *,
             coverage_dir=None, test_name="cascade", with_fp=False):
    _write_patterns(elf, case_dir)
    log = case_dir / "run.log"
    simulation([simv, *runtime_flags(coverage_dir, coverage_dir is not None, test_name=test_name),
             f"+precov_max_cycles={max_cycles}"], case_dir, log, 600)
    return read_signature(log, with_fp=with_fp)


def run(workspace: Path, elf: Path, run_dir: Path, max_cycles: int, *, coverage=False) -> list[int]:
    simv = build(workspace, run_dir, coverage=coverage)
    return simulate(simv, elf, run_dir, max_cycles, coverage_dir=run_dir if coverage else None)
