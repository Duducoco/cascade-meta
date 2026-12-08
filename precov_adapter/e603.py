import os
import re
from pathlib import Path

from .elf import load_segments
from .coverage import compile_flags, runtime_flags
from .native_vcs import command, read_signature, retirement_monitor, simulation

BOOT_ADDR = 0x80000000
REG_DUMP_ADDR = 0x800FF000
STOP_ADDR = 0x800FF010
XLEN = 64


def read_machine_traps(log: Path) -> list[int]:
    trace_started = False
    traps = []
    for line in log.read_text(errors="replace").splitlines():
        line = line.strip()
        if line == "PRECOV_M_TRAP_TRACE" and not trace_started:
            trace_started = True
        elif line.startswith("PRECOV_M_TRAP"):
            match = re.fullmatch(r"PRECOV_M_TRAP ([0-9a-fA-F]{16})", line)
            if not trace_started or match is None:
                raise ValueError(f"Invalid E603 machine trap trace: {log}")
            traps.append(int(match[1], 16))
        elif line == "PRECOV_STOP":
            break
    if not trace_started:
        raise ValueError(f"Missing E603 machine trap trace: {log}")
    return traps


def build(workspace: Path, build_dir: Path, *, coverage=False) -> Path:
    dut = workspace / "e603_hbird"
    work_dir = build_dir / "build"
    work_dir.mkdir()
    ram = dut / "design/soc/e603_subsys_axi2sram.v"
    local_ram = work_dir / ram.name
    ram_source, matches = re.subn(
        r"^(\s*localparam RAM_AW = )29;$", r"\g<1>20;", ram.read_text(), flags=re.MULTILINE,
    )
    if matches != 1:
        raise RuntimeError(f"Cannot identify the address width in {ram}")
    local_ram.write_text(ram_source)

    bench = dut / "tb/tb_top.v"
    local_bench = work_dir / bench.name
    local_bench.write_text(re.sub(
        r"^[ \t]*\$(?:fsdbDump|vcdplus)[^\n]*\n", "", bench.read_text(), flags=re.MULTILINE,
    ))
    substitutions = {ram: local_ram, bench: local_bench}
    sources = sorted(dut.glob("design/*/*.v")) + sorted(dut.glob("tb/*.v"))
    includes = "+".join(str(dut / path) for path in ("design/core", "design/tech", "design/soc", "tb"))
    monitor = Path(__file__).with_name("e603_monitor.sv")
    simv = work_dir / "simv"
    command([
        os.environ.get("VCS", "vcs"), "-full64", "-sverilog", "+v2k", "-timescale=1ns/1ps",
        *compile_flags(build_dir, coverage),
        "+define+N600_XLEN=64+DISABLE_SV_ASSERTION+FLASH_SIM", "-top", "tb_top", "-top",
        "precov_e603_monitor", f"+incdir+{includes}", "-CC", f"-I{dut / 'vsim'}", "-o", simv,
        *(substitutions.get(source, source) for source in sources), dut / "tb/elf_ini_mem.c", monitor,
        *retirement_monitor(workspace, "e603"),
    ], work_dir, build_dir / "build.log", 600)
    return simv


def simulate(simv: Path, elf: Path, case_dir: Path, max_cycles: int, *,
             coverage_dir=None, test_name="cascade", with_fp=False, trace_m_traps=False):
    entry, segments = load_segments(elf)
    if entry != BOOT_ADDR or any(
        not BOOT_ADDR <= addr < addr + len(payload) <= REG_DUMP_ADDR
        for addr, payload in segments
    ):
        raise ValueError("E603 ELF must start at 0x80000000 and fit below its DDR signature area")

    log = case_dir / "run.log"
    simulation([simv, *runtime_flags(coverage_dir, coverage_dir is not None, test_name=test_name),
             *(["+precov_trace_m_traps"] if trace_m_traps else []),
             f"+TESTCASE={elf}", f"+precov_max_cycles={max_cycles}"], case_dir, log, 600)
    return read_signature(log, with_fp=with_fp)


def run(workspace: Path, elf: Path, run_dir: Path, max_cycles: int, *, coverage=False) -> list[int]:
    simv = build(workspace, run_dir, coverage=coverage)
    return simulate(simv, elf, run_dir, max_cycles, coverage_dir=run_dir if coverage else None)
