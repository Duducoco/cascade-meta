import argparse
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
import importlib
import json
import lzma
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from uuid import uuid4

from .elf import load_segments
from .coverage import TEST_NAME, Coverage
from .isa_test import ISA_PROFILES, make_case as isa_case
from .native_vcs import batch_lock
from .resume import (DELEGATION_RECIPE, INTEGER_RECIPE, ISA_RECIPE, PRIVILEGED_RECIPE, PRIVILEGED_RECIPES,
                     UPSTREAM_RECIPE, archive, completed_case,
                     executable_hash, find_build, load_batch, read_json, write_json)


CASCADE = Path(__file__).resolve().parents[1]
TARGETS = ("rocket", "e603", "vexriscv", "c910")
CASE_MEMORY_BYTES = 1 << 16
UPSTREAM_RECIPES = (UPSTREAM_RECIPE, *PRIVILEGED_RECIPES)


def upstream_isa(target):
    return "rv32im" if target.XLEN == 32 else "rv64imfdc"


def privilege_profile(target, recipe):
    return "msu" if recipe in PRIVILEGED_RECIPES and "s" in ISA_PROFILES[target.__name__.split('.')[-1]][1] else "m"


def setup_run(target, run_dir, recipe=None):
    design = f"precov-{target.__name__.split('.')[-1]}"
    config = run_dir / design / "meta"
    config.mkdir(parents=True, exist_ok=True)
    (run_dir / "design_repos.json").write_text(json.dumps({design: design}))
    isa = upstream_isa(target) if recipe in UPSTREAM_RECIPES else f"rv{target.XLEN}im"
    privilege = privilege_profile(target, recipe)
    (config / "cfg.json").write_text(json.dumps({
        "bootaddr": hex(target.BOOT_ADDR),
        "regdumpaddr": hex(target.REG_DUMP_ADDR),
        "fpregdumpaddr": hex(target.REG_DUMP_ADDR + 8),
        "stopsigaddr": hex(target.STOP_ADDR),
        "marchflags": f"-march={isa} -mabi={'ilp32' if target.XLEN == 32 else 'lp64'}",
        "misaligned_data_supported": False,
        "privlvs": privilege,
        "privilege_conformance": privilege == "msu",
        "delegate_user_ecall": privilege == "msu" and recipe == DELEGATION_RECIPE,
        "mmu": [],
        "initialize_machine_csrs": False,
        "random_csrs": False,
    }))
    os.environ.update(
        CASCADE_ENV_SOURCED="yes",
        CASCADE_DESIGN_PROCESSING_ROOT=str(run_dir),
        CASCADE_DATADIR=str(run_dir),
        CASCADE_PATH_TO_FIGURES=str(run_dir / "figures"),
        CASCADE_SPIKE_STARTADDR=hex(target.BOOT_ADDR),
        CASCADE_SPIKE_MEMORY_BYTES=hex(CASE_MEMORY_BYTES),
    )
    sys.path.insert(0, str(CASCADE / "fuzzer"))
    return design


def smoke_case(target, design, run_dir):
    from types import SimpleNamespace

    from cascade.finalblock import finalblock
    from cascade.genasm import format_instruction
    from common.bytestoelf import gen_elf
    from params.fuzzparams import MAX_NUM_PICKABLE_REGS
    from rv.rv32i import rv32i_addi, rv32i_auipc, rv32i_beq, rv32i_lw, rv32i_sw

    registers = list(range(1, MAX_NUM_PICKABLE_REGS))
    program = [rv32i_addi(register, 0, register) for register in registers]
    program.extend([
        rv32i_auipc(31, 0),
        rv32i_addi(1, 0, -42),
        rv32i_sw(31, 1, 512),
        rv32i_lw(2, 31, 512),
        rv32i_beq(1, 2, 8),
        rv32i_addi(3, 0, 0),
    ])
    state = SimpleNamespace(num_pickable_regs=MAX_NUM_PICKABLE_REGS)
    final_instrs = finalblock(state, design)
    program.extend(instruction.gen_bytecode_int(is_spike_resolution=False)
                   for instruction in final_instrs)
    payload = b"".join(word.to_bytes(4, "little") for word in program).ljust(4096, b"\0")
    elf = run_dir / "smoke.elf"
    gen_elf(payload, target.BOOT_ADDR, target.BOOT_ADDR, elf, target.XLEN == 64)
    arch = f"rv{target.XLEN}im_zicsr_zifencei"
    asm_lines = [
        f'.attribute arch, "{arch}"',
        '.section .text.init,"ax",@progbits',
        ".option norvc",
        ".globl _start",
        "_start:",
        *(f"    addi x{register}, x0, {register}" for register in registers),
        "    auipc x31, 0x0",
        "    addi x1, x0, -42",
        "    sw x1, 512(x31)",
        "    lw x2, 512(x31)",
        "    beq x1, x2, .L_smoke_done",
        "    addi x3, x0, 0",
        ".L_smoke_done:",
        *(f"    {line}" for instruction in final_instrs
          for line in format_instruction(instruction, is_spike_resolution=False)[1]),
    ]
    (run_dir / "smoke.S").write_text("\n".join(asm_lines) + "\n", encoding="utf-8")
    expected = dict(zip(registers, registers))
    expected[1] = expected[2] = (1 << target.XLEN) - 42
    return elf, expected


def cascade_case(design, seed, privileged=False, delegation=False):
    from cascade.fuzzfromdescriptor import gen_fuzzerstate_elf_expectedvals
    from cascade.util import IntRegIndivState
    from common.spike import calibrate_spikespeed

    calibrate_spikespeed(1000)
    blocks, instructions = (12, 128) if privileged else (5, 32)
    if delegation:
        blocks, instructions = 24, 256
    state, elf, (reference, floating), *_ = gen_fuzzerstate_elf_expectedvals(
        CASE_MEMORY_BYTES, design, seed, blocks, privileged, True, max_num_instructions=instructions,
    )
    expected = {
        register: reference[register - 1]
        for register in range(1, state.num_pickable_regs)
        if state.intregpickstate.get_regstate(register) in (IntRegIndivState.FREE, IntRegIndivState.CONSUMED)
    }
    if not expected:
        raise ValueError("Cascade did not produce stable registers to compare")
    modes, causes = verify_privilege_trace(design, Path(elf), state) if privileged else (["M"], {})
    return Path(elf), expected, floating, modes, causes


def verify_privilege_trace(design, elf, state):
    from cascade.spikeresolution import spike_isa_for_rtl_elf
    from common.spike import run_trace_regs_at_pc_locs

    block_addresses = [*state.bb_start_addr_seq, state.final_bb_base_addr]
    requests = [(address, False, "priv") for address in block_addresses]
    expected_causes = {"mcause": 0}
    if state.delegate_user_ecall:
        expected_causes["scause"] = 0
    requests.extend((state.final_bb_base_addr, False, csr) for csr in expected_causes)
    trace = run_trace_regs_at_pc_locs(
        state.instance_to_str(), elf, spike_isa_for_rtl_elf(design), state.design_base_addr,
        requests, False, 0, 0, False,
    )
    observed = trace[:len(block_addresses)]
    causes = dict(zip(expected_causes, trace[len(block_addresses):]))
    expected = ["M", *(saved.privstate.name[0] for saved, _ in state.saved_priv_fpu_states)]
    if expected != observed or observed[-1] != "M":
        raise ValueError(f"Spike privilege trace mismatch: expected {expected}, observed {observed}")
    for previous, current in zip(expected, expected[1:]):
        if previous != "M" and current == "M":
            expected_causes["mcause"] = {"U": 8, "S": 9}[previous]
        if previous == "U" and current == "S" and state.delegate_user_ecall:
            expected_causes["scause"] = 8
    if causes != expected_causes:
        raise ValueError(f"Spike trap causes mismatch: expected {expected_causes}, observed {causes}")
    return observed, causes


def expected_machine_traps(modes):
    return [{"U": 8, "S": 9}[previous] for previous, current in zip(modes, modes[1:])
            if previous in ("U", "S") and current == "M"]


def simulate_and_verify_signature(target, name, elf, run_dir, max_cycles, simv, coverage, test_name, *,
                                  expected, expected_fp, causes, recipe, trace_m_traps, result):
    from params.fuzzparams import MAX_NUM_PICKABLE_FLOATING_REGS, MAX_NUM_PICKABLE_REGS

    observed, observed_fp = target.simulate(
        simv,
        elf,
        run_dir,
        max_cycles,
        coverage_dir=coverage.build_dir if coverage else None,
        test_name=test_name,
        with_fp=True,
        **({"trace_m_traps": True} if trace_m_traps else {}),
    )
    register_count = MAX_NUM_PICKABLE_REGS - 1
    int_count = register_count + len(causes)
    if len(observed) != int_count:
        raise ValueError(f"Expected {int_count} integer signature writes, got {len(observed)}")
    observed, observed_causes = observed[:register_count], observed[register_count:]
    mismatches = {
        f"x{reg}": [expected[reg], observed[reg - 1]]
        for reg in expected
        if expected[reg] != observed[reg - 1]
    }
    for (csr, expected_cause), observed_cause in zip(causes.items(), observed_causes):
        if csr == "mcause" and trace_m_traps:
            result["final_mcause"] = observed_cause
            observed_traps = target.read_machine_traps(run_dir / "run.log")
            result["observed_m_traps"] = observed_traps
            if observed_traps != result["expected_m_traps"]:
                mismatches["m_traps"] = [result["expected_m_traps"], observed_traps]
            observed_cause = observed_traps[-1] if observed_traps else 0
        result[f"observed_{csr}"] = observed_cause
        if observed_cause != expected_cause:
            mismatches[csr] = [expected_cause, observed_cause]
    fp_count = MAX_NUM_PICKABLE_FLOATING_REGS if expected_fp else 0
    if len(observed_fp) != fp_count:
        raise ValueError(f"Expected {fp_count} floating-point register writes, got {len(observed_fp)}")
    if recipe in UPSTREAM_RECIPES:
        result["observed_fp"] = observed_fp
        mismatches.update({
            f"f{reg}": [value, observed_fp[reg]]
            for reg, value in enumerate(expected_fp)
            if value != observed_fp[reg]
        })
    result.update(observed=observed, mismatches=mismatches, status="fail" if mismatches else "pass")
    if coverage and not mismatches:
        try:
            result["coverage"] = coverage.capture(run_dir, test_name)
        except (OSError, ValueError, RuntimeError) as error:
            result.update(status="fail", coverage_error=str(error))
    return result


def run_case(target, name, design, run_dir, seed, max_cycles, smoke, simv, coverage, test_name, *,
             isa_test=False, recipe=INTEGER_RECIPE):
    isa, features = ISA_PROFILES[name]
    random_isa = recipe == ISA_RECIPE and "f" in features
    expected_fp = []
    causes = {}
    if isa_test:
        elf, expected = isa_case(target, design, run_dir, isa)
    elif random_isa:
        elf, expected = isa_case(target, design, run_dir, isa, seed=seed)
    elif smoke:
        elf, expected = smoke_case(target, design, run_dir)
    else:
        privileged = privilege_profile(target, recipe) == "msu"
        elf, expected, expected_fp, modes, causes = cascade_case(
            design, seed, privileged, privileged and recipe == DELEGATION_RECIPE,
        )
    if elf.parent != run_dir:
        src_asm = elf.with_suffix(".S")
        elf = elf.rename(run_dir / elf.name)
        if src_asm.is_file():
            src_asm.rename(elf.with_suffix(".S"))
    asm = elf.with_suffix(".S")
    entry, _ = load_segments(elf)
    if entry != target.BOOT_ADDR:
        raise ValueError(f"Unexpected {name} ELF entry {entry:#x}")
    result = {"dut": name, "seed": None if smoke or isa_test else seed, "elf": elf.name, "expected": expected}
    if asm.is_file():
        result["asm"] = asm.name
        result["assembly_sha256"] = sha256(asm.read_bytes()).hexdigest()
    if isa_test:
        result.update(test="isa", isa=isa, features=features)
    elif recipe == ISA_RECIPE:
        result.update(recipe=recipe, test=ISA_RECIPE if random_isa else INTEGER_RECIPE,
                      isa=isa, features=features)
    elif recipe in UPSTREAM_RECIPES:
        result.update(recipe=recipe, test=recipe, isa=upstream_isa(target),
                      privilege=privilege_profile(target, recipe), expected_fp=expected_fp)
        if recipe in PRIVILEGED_RECIPES:
            result.update(spike_privilege_trace=modes, expected_mcause=causes.get("mcause"))
            if recipe == DELEGATION_RECIPE:
                result["expected_scause"] = causes.get("scause")
    trace_m_traps = name == "e603" and "mcause" in causes
    if trace_m_traps:
        result["expected_m_traps"] = expected_machine_traps(modes)
    if simv is not None:
        simulate_and_verify_signature(
            target, name, elf, run_dir, max_cycles, simv, coverage, test_name,
            expected=expected, expected_fp=expected_fp, causes=causes, recipe=recipe,
            trace_m_traps=trace_m_traps, result=result,
        )
    write_json(run_dir / "result.json", result)
    if result.get("mismatches"):
        raise ValueError(f"Register mismatches: {result['mismatches']}")
    if result.get("coverage_error"):
        raise RuntimeError(result["coverage_error"])
    label = "ISA" if isa_test else f"seed={seed}"
    print(f"{name} {label} {'generated' if simv is None else 'PASS'} ({len(expected) + len(expected_fp)} registers)", flush=True)
    return result


def run_dut(workspace, name, output, seeds, max_cycles, smoke, generate_only, collect_coverage, resume=None, *,
            isa_test=False, recipe=None, reuse_build_from=None):
    batch_dir = resume or Path(tempfile.mkdtemp(prefix=f"{name}-", dir=output))
    print(f"{name} {batch_dir}", flush=True)
    with batch_lock(batch_dir):
        if isa_test:
            isa, features = ISA_PROFILES[name]
            if name == "vexriscv":
                reason = "Configured for RV32IM and M-mode; F/D, C and S/U unavailable"
                write_json(batch_dir / "result.json", {"dut": name, "test": "isa", "status": "skip",
                           "isa": isa, "features": features, "reason": reason})
                print(f"{name} ISA SKIP {reason}", flush=True)
                return 0
            target = importlib.import_module(f".{name}", __package__)
            design = setup_run(target, batch_dir)
            simv = None if generate_only else target.build(workspace, batch_dir, coverage=collect_coverage)
            coverage = Coverage(workspace, name, batch_dir, simv) if collect_coverage else None
            run_case(target, name, design, batch_dir, None, max_cycles or 200_000, False,
                     simv, coverage, "cascade_isa", isa_test=True)
            return 0
        return run_batch(workspace, name, batch_dir, seeds, max_cycles, smoke, generate_only,
                         collect_coverage, resuming=resume is not None, recipe=recipe,
                         reuse_build_from=reuse_build_from)


def run_batch(workspace, name, batch_dir, seeds, max_cycles, smoke, generate_only, collect_coverage, *, resuming,
              recipe, reuse_build_from=None):
    target = importlib.import_module(f".{name}", __package__)
    build_hash = None
    if resuming:
        seeds, max_cycles, build_hash, saved_recipe, saved_build_dir = load_batch(batch_dir, name, seeds, max_cycles)
        if recipe is not None and recipe != saved_recipe:
            raise ValueError("Specified recipe must match the saved batch")
        recipe = saved_recipe
        if len(seeds) < 2 or len(set(seeds)) != len(seeds) or any(type(seed) is not int or seed < 0 for seed in seeds):
            raise ValueError("Resuming an unfinished legacy batch requires its original --seed values")
    else:
        seeds = seeds or [1]
        max_cycles = max_cycles or 200_000
        recipe = recipe or INTEGER_RECIPE
    design = setup_run(target, batch_dir, recipe)
    multiple = len(seeds) > 1
    build_name = "vcs-trap-trace" if name == "e603" and recipe in PRIVILEGED_RECIPES else "vcs"
    build_dir = batch_dir / build_name if multiple else batch_dir
    simv = None
    checkpoint = batch_dir / "checkpoint.json"
    save_state = multiple and collect_coverage
    if reuse_build_from is not None:
        if resuming or not multiple or not collect_coverage or generate_only:
            raise ValueError("--reuse-build-from requires a new multi-seed coverage batch")
        previous_checkpoint = read_json(reuse_build_from / "checkpoint.json")
        if (previous_checkpoint.get("version") != 1 or previous_checkpoint.get("dut") != name or
                not previous_checkpoint.get("coverage") or previous_checkpoint.get("recipe") != recipe or
                previous_checkpoint.get("build_dir") != build_name or
                not previous_checkpoint.get("simv_sha256")):
            raise ValueError(f"Incompatible saved Cascade build: {reuse_build_from}")
        previous_build_dir = reuse_build_from / build_name
        simv, build_hash = find_build(previous_build_dir, previous_checkpoint["simv_sha256"])
        if simv is None:
            raise ValueError(f"Saved Cascade build is incomplete: {previous_build_dir}")
        build_dir.parent.mkdir(parents=True, exist_ok=True)
        build_dir.symlink_to(previous_build_dir.resolve(), target_is_directory=True)
    if resuming:
        if saved_build_dir != build_name:
            if (saved_build_dir, build_name) != ("vcs", "vcs-trap-trace"):
                raise ValueError(f"Incompatible saved build directory: {saved_build_dir}")
            build_hash = None
        simv, build_hash = find_build(build_dir, build_hash)
    if save_state:
        state = {"version": 1, "dut": name, "seeds": seeds, "max_cycles": max_cycles,
                 "coverage": True, "simv_sha256": build_hash, "recipe": recipe, "build_dir": build_name}
        write_json(checkpoint, state)
    if not generate_only and simv is None:
        build_dir.mkdir(exist_ok=True)
        simv = target.build(workspace, build_dir, coverage=collect_coverage)
        if save_state:
            state["simv_sha256"] = executable_hash(simv)
            write_json(checkpoint, state)
    coverage = Coverage(workspace, name, build_dir, simv) if collect_coverage else None
    if reuse_build_from is not None:
        coverage.validate_layout()
    measured_run = os.environ.get("PRECOV_CONVERGENCE_RUN")
    if measured_run:
        if coverage is None or os.environ.get("PRECOV_CONVERGENCE") != "1":
            raise ValueError("convergence requires an instrumented coverage batch")
        sys.path.insert(0, str(workspace / "dv/convergence"))
        import layout
        import receipt as receipts

        dut = "VexRiscv" if name == "vexriscv" else name
        if not coverage.points.exists() and name == "e603":
            with tempfile.TemporaryDirectory(prefix=".layout-", dir=batch_dir) as temporary:
                warmup = Path(temporary)
                test_name = f"layout_{uuid4().hex[:12]}"
                run_case(target, name, design, warmup, seeds[0], max_cycles, smoke, simv, coverage,
                         test_name, recipe=recipe)
        coverage.index()
        layout.register(Path(os.environ["PRECOV_CONVERGENCE_ROOT"]), "cascade", coverage.points,
                        Path(measured_run), dut=dut)
    if resuming:
        coverage.validate_layout()
    if measured_run:
        receipts.clock(Path(measured_run))

    cases = []
    bitmaps = []
    failed = False
    retrying = False
    for seed in seeds:
        test_name = f"{TEST_NAME}_seed_{seed}" if multiple else TEST_NAME
        case_dir = batch_dir / f"seed-{seed}" if multiple else batch_dir
        result = completed_case(case_dir, name, seed, coverage, test_name, recipe) if resuming else None
        if result is not None:
            bitmaps.append(case_dir / result["coverage"]["bitmap"])
            cases.append({"seed": seed, "status": "pass", "result": f"seed-{seed}/result.json", "reused": True})
            print(f"{name} seed={seed} reused", flush=True)
            continue
        if resuming:
            if not retrying:
                write_json(batch_dir / "batch.json", {"dut": name, "status": "running", "recipe": recipe,
                           "cases": [{"seed": value} for value in seeds]})
                retrying = True
            (batch_dir / "merged-hits.bin").unlink(missing_ok=True)
            if case_dir.exists():
                archive(case_dir)
            test_name = f"{test_name}_retry_{uuid4().hex[:12]}"
        case_dir.mkdir(exist_ok=True)
        measurement = receipts.start(Path(measured_run).resolve(), case_dir, f"seed-{seed}", seed) if measured_run else None
        try:
            result = run_case(target, name, design, case_dir, seed, max_cycles, smoke, simv, coverage,
                              test_name, recipe=recipe)
        except (OSError, ValueError, RuntimeError, AssertionError, subprocess.SubprocessError) as error:
            failed = True
            result = {"status": "fail", "error": str(error) or type(error).__name__}
            if not (case_dir / "result.json").exists():
                write_json(case_dir / "result.json", {"dut": name, "seed": seed, "recipe": recipe, **result})
            print(f"{name} seed={seed} FAIL {result['error']}", file=sys.stderr, flush=True)
        if measurement is not None:
            bitmap = case_dir / result["coverage"]["bitmap"] if "coverage" in result else None
            status = receipts.finish(measurement, case_dir, "passed" if result["status"] == "pass" else "failed", bitmap)
            failed |= status != "passed"
        if "coverage" in result:
            bitmaps.append(case_dir / result["coverage"]["bitmap"])
        cases.append({"seed": seed, "status": result.get("status", "generated"),
                      "result": str((case_dir / "result.json").relative_to(batch_dir))})

    if multiple:
        summary = {"dut": name, "cases": cases, "recipe": recipe, "status": "fail" if failed else "pass"}
        if coverage and not failed:
            try:
                summary["coverage"] = coverage.merge(batch_dir, bitmaps)
            except (OSError, ValueError, RuntimeError) as error:
                failed = True
                summary.update(status="fail", coverage_error=str(error))
                print(f"{name} coverage merge failed. {error}", file=sys.stderr, flush=True)
        write_json(batch_dir / "batch.json", summary)
    return int(failed)


def _emit_asm_worker(task):
    name, recipe, seed, elf_path, asm_path, overwrite = task
    if asm_path.is_file() and not overwrite:
        return "skipped"
    target = importlib.import_module(f".{name}", __package__)
    with tempfile.TemporaryDirectory(prefix=f".emit-asm-{name}-") as tmp:
        design = setup_run(target, Path(tmp), recipe=recipe)
        import common.designcfgs as dcfg
        if hasattr(dcfg, "DESIGN_CFGS"):
            dcfg.DESIGN_CFGS.clear()
        from cascade.genasm import gen_asm_from_bbs, rehydrate_fuzzerstate_from_elf

        privileged = privilege_profile(target, recipe) == "msu"
        blocks, instructions = (12, 128) if privileged else (5, 32)
        if privileged and recipe == DELEGATION_RECIPE:
            blocks, instructions = 24, 256
        fuzzerstate, base_addr = rehydrate_fuzzerstate_from_elf(
            CASE_MEMORY_BYTES,
            design,
            seed,
            blocks,
            privileged,
            elf_path,
            max_num_instructions=instructions,
        )
        with tempfile.NamedTemporaryFile(dir=asm_path.parent, prefix=".asm-", suffix=".tmp", delete=False) as stream:
            temporary = Path(stream.name)
        try:
            gen_asm_from_bbs(fuzzerstate, False, "rtl", fuzzerstate.instance_to_str(), base_addr, destination_path=temporary)
            temporary.replace(asm_path)
        finally:
            temporary.unlink(missing_ok=True)
    return "written"


def emit_asm_for_directory(name, root: Path, *, jobs: int = 1, overwrite: bool = False):
    tasks = []
    for result_path in sorted(root.rglob("result.json")):
        try:
            record = read_json(result_path)
        except (OSError, ValueError):
            continue
        if record.get("dut") != name or type(record.get("seed")) is not int or not record.get("elf"):
            continue
        recipe = record.get("recipe") or INTEGER_RECIPE
        if recipe == ISA_RECIPE:
            continue
        elf_path = result_path.parent / record["elf"]
        if not elf_path.is_file():
            continue
        tasks.append((name, recipe, record["seed"], elf_path, elf_path.with_suffix(".S"), overwrite))
    if not tasks:
        print(f"{name} emit-asm: 0 matching cases under {root}", flush=True)
        return 0
    written = skipped = 0
    if jobs <= 1:
        results = map(_emit_asm_worker, tasks)
    else:
        with ProcessPoolExecutor(max_workers=jobs) as executor:
            results = list(executor.map(_emit_asm_worker, tasks, chunksize=8))
    for status in results:
        if status == "written":
            written += 1
        else:
            skipped += 1
    print(f"{name} emit-asm: written={written} skipped={skipped} total={len(tasks)}", flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description="Run a bounded Cascade functional test on a PreCov-Lab VCS DUT")
    parser.add_argument("dut", choices=[*TARGETS, "all"])
    parser.add_argument("--workspace", type=Path, default=CASCADE.parents[1])
    parser.add_argument("--output", type=Path, default=CASCADE / "tmp" / "precov")
    parser.add_argument("--seed", type=int, action="append", help="seed for a functional test, repeat to run a batch (default: 1)")
    parser.add_argument("--max-cycles", type=int, help="simulation cycle limit (default: 200000 or saved batch limit)")
    case_mode = parser.add_mutually_exclusive_group()
    case_mode.add_argument("--smoke", action="store_true", help="use a directed ELF to check the loader and monitor")
    case_mode.add_argument("--isa-test", action="store_true", help="check the DUT's supported F/D, C and M/S/U instructions")
    case_mode.add_argument("--isa-random", action="store_true", help="generate seeded cases for the DUT's supported ISA")
    case_mode.add_argument("--upstream-random", action="store_true", help="run Cascade's seeded instruction generator with the DUT's regression ISA profile")
    case_mode.add_argument("--upstream-privileged", action="store_true", help="enable Cascade's S/U generation on supported DUTs")
    case_mode.add_argument("--upstream-delegation", action="store_true", help="exercise SRET and delegated user ECALL on supported DUTs")
    parser.add_argument("--generate-only", action="store_true", help="retain the ELF and reference without launching VCS")
    parser.add_argument("--coverage", action="store_true", help="export a VCS point table and coverage bitmap")
    parser.add_argument("--resume", type=Path, help="continue an existing coverage batch (with all, pass its output parent)")
    parser.add_argument("--reuse-build-from", type=Path,
                        help="reuse a compatible instrumented build from a completed batch for a new seed batch")
    parser.add_argument("--emit-asm", type=Path,
                        help="backfill canonical .S files from existing Cascade ELFs under this directory without running Spike")
    parser.add_argument("--overwrite-asm", action="store_true", help="overwrite existing .S files in --emit-asm mode")
    parser.add_argument("--jobs", type=int, default=1, help="worker processes for --emit-asm")
    args = parser.parse_args()
    if args.emit_asm is not None:
        if not args.emit_asm.is_dir():
            parser.error(f"--emit-asm directory does not exist: {args.emit_asm}")
        if args.jobs <= 0:
            parser.error("--jobs must be positive")
        if args.dut != "all":
            try:
                return emit_asm_for_directory(args.dut, args.emit_asm.resolve(), jobs=args.jobs, overwrite=args.overwrite_asm)
            except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
                parser.exit(1, f"{args.dut}: {error}\n")
        failures = False
        for name in TARGETS:
            child = [sys.executable, "-m", __package__, name, "--emit-asm", str(args.emit_asm), "--jobs", str(args.jobs)]
            if args.overwrite_asm:
                child.append("--overwrite-asm")
            failures |= subprocess.run(child).returncode != 0
        return int(failures)
    seeds = args.seed or []
    recipe = next((value for enabled, value in ((args.upstream_delegation, DELEGATION_RECIPE),
                  (args.upstream_privileged, PRIVILEGED_RECIPE),
                  (args.upstream_random, UPSTREAM_RECIPE), (args.isa_random, ISA_RECIPE)) if enabled), None)
    if args.max_cycles is not None and args.max_cycles <= 0:
        parser.error("--max-cycles must be positive")
    if args.coverage and args.generate_only:
        parser.error("--coverage requires VCS simulation")
    if any(seed < 0 for seed in seeds) or len(set(seeds)) != len(seeds):
        parser.error("--seed values must be distinct nonnegative integers")
    if args.smoke and len(seeds) > 1:
        parser.error("--smoke runs a single directed test")
    if args.isa_test and (seeds or args.resume):
        parser.error("--isa-test runs one directed case per DUT")
    if args.reuse_build_from is not None and (args.isa_test or len(seeds) < 2 or not args.coverage):
        parser.error("--reuse-build-from requires at least two seeds and --coverage")
    if args.resume:
        if args.generate_only or args.smoke or args.reuse_build_from or not args.resume.is_dir():
            parser.error("--resume requires an existing coverage batch directory and simulation")
        args.coverage = True
    else:
        args.output.mkdir(parents=True, exist_ok=True)
    if args.reuse_build_from is not None and (args.dut == "all" or not args.reuse_build_from.is_dir()):
        parser.error("--reuse-build-from requires one DUT and an existing batch directory")
    if args.dut != "all":
        try:
            return run_dut(args.workspace.resolve(), args.dut, args.output.resolve(), seeds, args.max_cycles,
                           args.smoke, args.generate_only, args.coverage, args.resume.resolve() if args.resume else None,
                           isa_test=args.isa_test, recipe=recipe,
                           reuse_build_from=args.reuse_build_from.resolve() if args.reuse_build_from else None)
        except (OSError, ValueError, RuntimeError, KeyError, TypeError, EOFError, lzma.LZMAError, subprocess.SubprocessError) as error:
            parser.exit(1, f"{args.dut}: {error}\n")
    resume_dirs = {}
    if args.resume:
        for name in TARGETS:
            choices = [path for path in args.resume.glob(f"{name}-*") if path.is_dir()]
            if len(choices) > 1:
                parser.error(f"Found multiple {name} batches under {args.resume}")
            if choices:
                resume_dirs[name] = choices[0]
        if not resume_dirs:
            parser.error(f"No DUT batches under {args.resume}")
        try:
            for name, directory in resume_dirs.items():
                saved_seeds, _, _, saved_recipe, _ = load_batch(directory, name, seeds, args.max_cycles)
                if recipe is not None and recipe != saved_recipe:
                    raise ValueError("All resumed DUTs must use the same recipe")
                seeds = seeds or saved_seeds
                recipe = saved_recipe
        except (OSError, ValueError, KeyError, TypeError) as error:
            parser.exit(1, f"{error}\n")
        if len(seeds) < 2:
            parser.error("Specify the original --seed values to resume this directory")
    failures = False
    for name in TARGETS:
        child = [sys.executable, "-m", __package__, name, "--workspace", str(args.workspace),
                 "--output", str(args.resume or args.output)]
        if args.max_cycles is not None:
            child.extend(("--max-cycles", str(args.max_cycles)))
        if name in resume_dirs:
            child.extend(("--resume", str(resume_dirs[name])))
        for seed in seeds:
            child.extend(("--seed", str(seed)))
        child.extend(flag for enabled, flag in ((args.smoke, "--smoke"), (args.isa_test, "--isa-test"),
                     (recipe == ISA_RECIPE, "--isa-random"),
                     (recipe == UPSTREAM_RECIPE, "--upstream-random"),
                     (recipe == PRIVILEGED_RECIPE, "--upstream-privileged"),
                     (recipe == DELEGATION_RECIPE, "--upstream-delegation"),
                     (args.generate_only, "--generate-only"), (args.coverage, "--coverage")) if enabled)
        failures |= subprocess.run(child).returncode != 0
    return int(failures)


if __name__ == "__main__":
    raise SystemExit(main())
