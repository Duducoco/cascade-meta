import os
from pathlib import Path
from shutil import which

from .elf import load_segments
from .coverage import compile_flags, runtime_flags
from .native_vcs import command, read_signature, retirement_monitor, simulation


BOOT_ADDR = 0x80000000
REG_DUMP_ADDR = 0x60000008
STOP_ADDR = 0x60000000
XLEN = 64


def _write_image(elf: Path, image: Path) -> int:
    _, segments = load_segments(elf)
    if any(address < BOOT_ADDR or address + len(data) > BOOT_ADDR + (1 << 28)
           for address, data in segments):
        raise ValueError("ELF segment is outside Rocket DRAM")
    words = (max(address + len(data) for address, data in segments) - BOOT_ADDR + 7) // 8
    memory = bytearray(words * 8)
    for address, data in segments:
        offset = address - BOOT_ADDR
        memory[offset:offset + len(data)] = data
    with image.open("w") as output:
        for offset in range(0, len(memory), 8):
            output.write(f"{int.from_bytes(memory[offset:offset + 8], 'little'):016x}\n")
    return words


def build(workspace: Path, build_dir: Path, *, coverage=False) -> Path:
    source = workspace / "rocket-chip"
    rtl = Path(os.environ.get("ROCKET_VCS_RTL", workspace / "dv/out/builds/rocket/rtl")).resolve()
    filelist = rtl / "filelist.f"
    if not filelist.is_file():
        raise RuntimeError(f"Generate Rocket DefaultConfig RTL or set ROCKET_VCS_RTL: {filelist}")

    spike = which("spike")
    spike_root = os.environ.get("SPIKE_ROOT") or (Path(spike).resolve().parent.parent if spike else None)
    if not spike_root or not (Path(spike_root) / "lib/libfesvr.a").is_file():
        raise RuntimeError("Set SPIKE_ROOT to a Spike installation containing lib/libfesvr.a")
    spike_root = Path(spike_root).resolve()

    rtl_files = [rtl / name for name in filelist.read_text().splitlines()
                 if name.endswith((".sv", ".v"))]
    if not any(path.stem == "EICG_wrapper" for path in rtl_files):
        rtl_files.append(source / "src/main/resources/vsrc/EICG_wrapper.v")
    local_filelist = build_dir / "rocket-rtl.f"
    local_filelist.write_text("".join(f"{path}\n" for path in rtl_files))

    simv = build_dir / "simv"
    command([os.environ.get("ROCKET_VCS", "vcs"), "-full64", "-sverilog", "-timescale=1ns/1ps",
             "-top", "PreCovRocketDriver", f"-j{os.environ.get('ROCKET_VCS_JOBS', '8')}",
             "+vcs+initreg+random", "+define+PRINTF_COND=0", "-f", str(local_filelist),
             *compile_flags(build_dir, coverage, "PreCovRocketDriver.harness.ldut"),
             str(Path(__file__).with_name("rocket_tb.sv").resolve()),
             *retirement_monitor(workspace, "rocket"),
             str(workspace / "dv/vcs/rocket/preload_dtm.cc"),
             "-CFLAGS", f"-I{spike_root}/include -I{source / 'src/main/resources/csrc'}", "-LDFLAGS",
             f"-Wl,--whole-archive {spike_root}/lib/libfesvr.a -Wl,--no-whole-archive",
             "-o", str(simv)], build_dir, build_dir / "build.log", 600)
    return simv


def simulate(simv: Path, elf: Path, case_dir: Path, max_cycles: int, *,
             coverage_dir=None, test_name="cascade", with_fp=False):
    words = _write_image(elf, case_dir / "program.mem")
    run_log = case_dir / "run.log"
    simulation([str(simv), "+permissive", *runtime_flags(coverage_dir, coverage_dir is not None, test_name=test_name),
             "+vcs+initreg+0", "+ntb_random_seed=1",
             "+rocket_image=program.mem", f"+rocket_words={words}",
             f"+max-cycles={max_cycles}", "+permissive-off", str(elf)], case_dir, run_log, 120,
            dict(os.environ, PRECOV_ROCKET_IMAGE_WORDS=str(words)))
    return read_signature(run_log, with_fp=with_fp)


def run(workspace: Path, elf: Path, run_dir: Path, max_cycles: int, *, coverage=False) -> list[int]:
    simv = build(workspace, run_dir, coverage=coverage)
    return simulate(simv, elf, run_dir, max_cycles, coverage_dir=run_dir if coverage else None)
