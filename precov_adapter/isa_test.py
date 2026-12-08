import operator
import random
import re
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace


ISA_PROFILES = {
    "rocket": ("rv64imafdc_zicsr", ("f", "d", "c", "m", "s", "u")),
    "e603": ("rv64imafdc_zicsr", ("f", "d", "c", "m", "s", "u")),
    "c910": ("rv64imafdc_zicsr", ("f", "d", "c", "m", "s", "u")),
    "vexriscv": ("rv32im", ("m",)),
}

def _float_bits(value, encoding):
    return int.from_bytes(struct.pack(encoding, value), "little")


def _parameters(seed):
    if seed is None:
        left, right = 1.5, 2.25
        operation = "add"
        compressed_start, compressed_delta = 3, 4
        compressed_branch = user_first = 0
        supervisor_step = user_step = 1
    else:
        rng = random.Random(seed)
        left, right = (rng.randint(1, 63) / 4 for _ in range(2))
        operation = rng.choice(("add", "sub", "mul"))
        compressed_start, compressed_delta = rng.randint(-32, 31), rng.randint(1, 31)
        compressed_branch, user_first = rng.randrange(2), rng.randrange(2)
        supervisor_step, user_step = rng.randint(1, 31), rng.randint(1, 31)

    compute = {"add": operator.add, "sub": operator.sub, "mul": operator.mul}[operation]
    fp_result = compute(left, right)
    single = _float_bits(fp_result, "<f")
    if single & (1 << 31):
        single |= 0xFFFFFFFF00000000
    compressed_result = (compressed_start + compressed_delta) % (1 << 64)
    expected = {1: single, 2: _float_bits(fp_result, "<d"), 4: compressed_result,
                5: 9, 6: 8, 7: supervisor_step + user_step, 8: compressed_result}
    defines = {"FP_LEFT": hex(_float_bits(left, "<f")), "FP_RIGHT": hex(_float_bits(right, "<f")),
               "FP_SINGLE": f"f{operation}.s", "FP_DOUBLE": f"f{operation}.d",
               "COMPRESSED_START": compressed_start, "COMPRESSED_DELTA": compressed_delta,
               "COMPRESSED_BRANCH": compressed_branch, "USER_FIRST": user_first,
               "SUPERVISOR_STEP": supervisor_step, "USER_STEP": user_step}
    return defines, expected


def make_case(target, design, case_dir: Path, isa: str, *, seed=None):
    from cascade.finalblock import finalblock
    from cascade.genasm import format_instruction
    from params.fuzzparams import MAX_NUM_PICKABLE_REGS

    source = case_dir / "isa-test.S"
    assembly = Path(__file__).with_name("isa_test.S").read_text()
    defines, expected_values = _parameters(seed)
    state = SimpleNamespace(num_pickable_regs=MAX_NUM_PICKABLE_REGS)
    signature = (
        f"    {line}\n"
        for instruction in finalblock(state, design)
        for line in format_instruction(instruction, is_spike_resolution=False)[1]
    )
    parameters = "".join(f"#define {name} {value}\n" for name, value in defines.items())
    source.write_text(parameters + assembly + "\n" + "".join(signature))
    link = case_dir / "isa-test.ld"
    link.write_text(f"ENTRY(_start)\nPHDRS {{ program PT_LOAD FLAGS(5); }}\n"
                    f"SECTIONS {{ . = {target.BOOT_ADDR:#x}; .text : {{ *(.text.init) }} :program }}\n")
    elf = case_dir / "isa-test.elf"
    with (case_dir / "assemble.log").open("w") as log:
        subprocess.run(["riscv64-unknown-elf-gcc", f"-march={isa}", "-mabi=lp64d", "-nostdlib", "-static",
                        "-Wl,--no-relax,--build-id=none", f"-DTEST_BASE={target.BOOT_ADDR:#x}",
                        "-T", link, source, "-o", elf], check=True, stdout=log, stderr=subprocess.STDOUT)
    symbols = subprocess.check_output(["riscv64-unknown-elf-nm", elf], text=True)
    start = next(int(row.split()[0], 16) for row in symbols.splitlines() if row.endswith(" T signature_start"))
    debug = case_dir / "spike-debug.txt"
    registers = range(1, MAX_NUM_PICKABLE_REGS)
    debug.write_text(f"until pc 0 {start:#x}\n" + "".join(f"reg 0 {reg}\n" for reg in registers) + "q\n")
    with (case_dir / "spike.log").open("w+") as log:
        subprocess.run(["spike", "-d", f"--debug-cmd={debug}", f"--isa={isa}", "--priv=msu",
                        f"--pc={target.BOOT_ADDR:#x}", f"-m{target.BOOT_ADDR:#x}:0x10000", elf],
                       check=True, timeout=15, stdout=log, stderr=subprocess.STDOUT)
        log.seek(0)
        values = re.findall(r"^\s*(0x[0-9a-fA-F]+)\s*$", log.read(), re.MULTILINE)
    if len(values) != len(registers):
        raise ValueError("Spike did not report the complete ISA signature")
    expected = {reg: expected_values.get(reg, 0) for reg in registers}
    if expected != dict(zip(registers, map(lambda value: int(value, 16), values))):
        raise ValueError(f"Spike signature disagrees with ISA expectations. See {case_dir / 'spike.log'}")
    return elf, expected
