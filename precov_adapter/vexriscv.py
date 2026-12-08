import os
from pathlib import Path

from .elf import load_segments
from .coverage import compile_flags, runtime_flags
from .native_vcs import command, read_signature, retirement_monitor, simulation


BOOT_ADDR = 0x80000000
REG_DUMP_ADDR = 0xF00FFF28
STOP_ADDR = 0xF00FFF20
XLEN = 32
MEMORY_BYTES = 1 << 16


def _write_memory_image(elf: Path, image: Path) -> None:
    _, segments = load_segments(elf)
    memory = bytearray(MEMORY_BYTES)
    for address, data in segments:
        offset = address - BOOT_ADDR
        if not data:
            continue
        if offset < 0 or offset + len(data) > MEMORY_BYTES:
            raise ValueError(f"ELF PT_LOAD at {address:#x} exceeds VexRiscv RAM")
        memory[offset:offset + len(data)] = data
    image.write_text("".join(f"{int.from_bytes(memory[offset:offset + 4], 'little'):08x}\n"
                             for offset in range(0, MEMORY_BYTES, 4)))


def build(workspace: Path, build_dir: Path, *, coverage=False) -> Path:
    rtl = Path(os.environ.get("PRECOV_VEX_RTL") or os.environ.get("GENFULL_RTL")
               or workspace / "VexRiscv/VexRiscv.v").resolve()
    if not rtl.is_file():
        raise RuntimeError(f"Generate VexRiscv GenFull RTL or set PRECOV_VEX_RTL: {rtl}")

    simv = build_dir / "simv"
    command([os.environ.get("VEX_VCS", "vcs"), "-full64", "-sverilog", "-top", "PreCovVexDriver",
             *compile_flags(build_dir, coverage, "PreCovVexDriver.dut"),
             "+vcs+initreg+random", str(rtl), str(Path(__file__).with_name("vexriscv_tb.sv").resolve()),
             *retirement_monitor(workspace, "VexRiscv"),
             "-o", str(simv)], build_dir, build_dir / "build.log", 600)
    return simv


def simulate(simv: Path, elf: Path, case_dir: Path, max_cycles: int, *,
             coverage_dir=None, test_name="cascade", with_fp=False):
    image = case_dir / "program.mem"
    _write_memory_image(elf, image)
    run_log = case_dir / "run.log"
    simulation([str(simv), *runtime_flags(coverage_dir, coverage_dir is not None, test_name=test_name),
             f"+image={image}", f"+max-cycles={max_cycles}", "+vcs+initreg+0", "+ntb_random_seed=1"],
            case_dir, run_log, 120)
    return read_signature(run_log, with_fp=with_fp)


def run(workspace: Path, elf: Path, run_dir: Path, max_cycles: int, *, coverage=False) -> list[int]:
    simv = build(workspace, run_dir, coverage=coverage)
    return simulate(simv, elf, run_dir, max_cycles, coverage_dir=run_dir if coverage else None)
