"""PreCov-enhanced (and matched vanilla A/B) Cascade runner with convergence instrumentation."""

import argparse
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
import importlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from time import perf_counter
from uuid import uuid4

from .__main__ import (
    CASCADE,
    DELEGATION_RECIPE,
    TARGETS,
    UPSTREAM_RECIPE,
    cascade_case,
    expected_machine_traps,
    privilege_profile,
    setup_run,
    simulate_and_verify_signature,
    upstream_isa,
)
from .coverage import TEST_NAME, Coverage
from .elf import load_segments
from .native_vcs import batch_lock
from .resume import executable_hash, find_build, read_json, write_json


_WORKER_STATE = {}


def _generate_one_worker(task):
    """Generate a single Cascade candidate (.elf, .S, expected regs) in a persistent per-worker scratch dir."""
    name, recipe, seed, candidate_dir_str, scratch_parent_str = task
    candidate_dir = Path(candidate_dir_str)
    meta_path = candidate_dir / "candidate.json"
    if meta_path.is_file():
        return read_json(meta_path)
    candidate_dir.mkdir(parents=True, exist_ok=True)
    started = perf_counter()

    key = (name, recipe, os.getpid())
    if key not in _WORKER_STATE:
        target = importlib.import_module(f".{name}", __package__)
        worker_dir = Path(scratch_parent_str) / f".casgen-worker-{name}-{os.getpid()}"
        worker_dir.mkdir(parents=True, exist_ok=True)
        design = setup_run(target, worker_dir, recipe=recipe)
        import common.designcfgs as dcfg

        if hasattr(dcfg, "DESIGN_CFGS"):
            dcfg.DESIGN_CFGS.clear()
        _WORKER_STATE[key] = (target, design, worker_dir)
    target, design, _ = _WORKER_STATE[key]

    privileged = privilege_profile(target, recipe) == "msu"
    delegation = privileged and recipe == DELEGATION_RECIPE
    elf, expected, expected_fp, modes, causes = cascade_case(design, seed, privileged, delegation)
    dest_elf = candidate_dir / elf.name
    shutil.move(str(elf), str(dest_elf))
    src_asm = elf.with_suffix(".S")
    dest_asm = dest_elf.with_suffix(".S")
    if src_asm.is_file():
        shutil.move(str(src_asm), str(dest_asm))
    else:
        raise RuntimeError(f"Cascade did not emit .S alongside {elf}")
    entry, _ = load_segments(dest_elf)
    if entry != target.BOOT_ADDR:
        raise ValueError(f"Unexpected {name} ELF entry {entry:#x}")
    record = {
        "case_id": f"seed-{seed}",
        "dut": name,
        "seed": seed,
        "recipe": recipe,
        "isa": upstream_isa(target),
        "privilege": privilege_profile(target, recipe),
        "elf": dest_elf.name,
        "asm": dest_asm.name,
        "assembly_sha256": sha256(dest_asm.read_bytes()).hexdigest(),
        "expected": {str(k): v for k, v in expected.items()},
        "expected_fp": expected_fp,
        "modes": modes,
        "causes": causes,
        "gen_seconds": perf_counter() - started,
    }
    write_json(meta_path, record)
    return record


def _simulate_prepared(target, name, candidate_dir: Path, meta: dict, simv: Path, coverage: Coverage,
                       max_cycles: int, test_name: str):
    """Run VCS simulation + register/FP/CSR signature check + coverage capture on a prepared candidate."""
    elf = candidate_dir / meta["elf"]
    expected = {int(k): v for k, v in meta["expected"].items()}
    expected_fp = meta["expected_fp"]
    causes = meta["causes"]
    modes = meta["modes"]
    recipe = meta["recipe"]
    trace_m_traps = name == "e603" and "mcause" in causes

    result = {
        "dut": name,
        "seed": meta["seed"],
        "elf": meta["elf"],
        "asm": meta["asm"],
        "assembly_sha256": meta["assembly_sha256"],
        "recipe": recipe,
        "test": recipe,
        "isa": meta["isa"],
        "privilege": meta["privilege"],
        "expected": expected,
        "expected_fp": expected_fp,
    }
    if trace_m_traps:
        result["expected_m_traps"] = expected_machine_traps(modes)
    simulate_and_verify_signature(
        target, name, elf, candidate_dir, max_cycles, simv, coverage, test_name,
        expected=expected, expected_fp=expected_fp, causes=causes, recipe=recipe,
        trace_m_traps=trace_m_traps, result=result,
    )
    write_json(candidate_dir / "result.json", result)
    return result


def run_campaign(args):
    workspace = args.workspace.resolve(strict=True)
    name = args.dut
    dut_id = "VexRiscv" if name == "vexriscv" else name
    target = importlib.import_module(f".{name}", __package__)
    recipe = UPSTREAM_RECIPE
    method = "cascade_precov" if args.precov_advisor else "cascade"

    exp_root = args.experiment_root.resolve(strict=True)
    run_root = exp_root / "runs" / dut_id / method / f"seed-{args.campaign_seed}"
    batch_dir = run_root / "native"
    batch_dir.mkdir(parents=True, exist_ok=True)
    candidates_root = batch_dir / "candidates"
    candidates_root.mkdir(exist_ok=True)

    sys.path.insert(0, str(workspace / "dv/convergence"))
    import advisor_client
    import layout
    import receipt as receipts

    with batch_lock(batch_dir):
        design = setup_run(target, batch_dir, recipe)
        build_dir = batch_dir / "vcs"
        if not build_dir.exists():
            if args.reuse_build_from is not None:
                prev_dir = args.reuse_build_from.resolve(strict=True)
                prev_ckpt = read_json(prev_dir / "checkpoint.json")
                prev_vcs = prev_dir / prev_ckpt["build_dir"]
                simv, _ = find_build(prev_vcs, prev_ckpt["simv_sha256"])
                if simv is None:
                    raise ValueError(f"Incomplete Cascade build: {prev_vcs}")
                build_dir.symlink_to(prev_vcs.resolve(), target_is_directory=True)
                simv, _ = find_build(build_dir, prev_ckpt["simv_sha256"])
            else:
                build_dir.mkdir(exist_ok=True)
                simv = target.build(workspace, build_dir, coverage=True)
        else:
            simv, _ = find_build(build_dir, None)
            if simv is None:
                raise ValueError(f"Missing simv in {build_dir}")

        coverage = Coverage(workspace, name, build_dir, simv)
        coverage.index()
        layout.register(exp_root, method, coverage.points, run_root, dut=dut_id)

        os.environ["PRECOV_CONVERGENCE"] = "1"
        os.environ["PRECOV_CONVERGENCE_ROOT"] = str(exp_root)
        os.environ["PRECOV_CONVERGENCE_RUN"] = str(run_root)
        os.environ["PRECOV_SIMV_WALL_SECONDS"] = str(args.simv_wall_seconds)
        receipts.resume_clock(run_root) if (run_root / "workload.json").exists() else receipts.clock(run_root)

        state_file = batch_dir / "campaign-state.json"
        if state_file.is_file():
            state = read_json(state_file)
            next_seed = state["next_seed"]
            completed = state["completed"]
            prepared_meta = state["prepared_meta"]
            timing = state["timing"]
        else:
            next_seed = args.seed_start
            completed = []
            prepared_meta = {}
            timing = {
                "gen_wall_seconds": 0.0,
                "register_seconds": 0.0,
                "propose_seconds": 0.0,
                "vcs_wall_seconds": 0.0,
                "observe_seconds": 0.0,
                "generated_candidates": 0,
                "excluded_candidates": 0,
            }

        remaining_attempts = args.budget - len(completed)
        if remaining_attempts <= 0:
            print(f"{dut_id} {method}: already reached budget {args.budget}", flush=True)
            return 0

        advisor_ctx = None
        if args.precov_advisor:
            use_root = args.use_root_target or (dut_id == "VexRiscv")
            active_limit = args.active_limit if args.active_limit is not None else (1 if use_root else 3)
            advisor_ctx = advisor_client.AdvisorClient(
                dut=dut_id,
                state_dir=batch_dir / "advisor-state",
                budget=args.budget,
                corpus=args.corpus,
                checkpoint=args.checkpoint,
                source_points=coverage.points,
                source_method=method,
                device=args.device,
                graph_workers=args.graph_workers,
                use_root_target=use_root,
                active_limit=active_limit,
                rotation_window=args.rotation_window,
                reference_limit=args.reference_limit,
                entropy_weight=args.entropy_weight,
                stderr_log=batch_dir / "advisor.stderr.log",
            )

        gen_pool = ProcessPoolExecutor(max_workers=max(1, args.gen_workers)) if args.precov_advisor else None
        try:
            for step in range(len(completed) + 1, args.budget + 1):
                if advisor_ctx is not None:
                    # Top up sliding candidate pool with oversample K fresh seeds per attempt
                    batch_seeds = list(range(next_seed, next_seed + args.oversample))
                    next_seed += args.oversample
                    tasks = [
                        (name, recipe, s, str(candidates_root / f"seed-{s}"), str(candidates_root))
                        for s in batch_seeds
                    ]
                    t0 = perf_counter()
                    records = list(gen_pool.map(_generate_one_worker, tasks))
                    timing["gen_wall_seconds"] += perf_counter() - t0
                    timing["generated_candidates"] += len(records)

                    reg_payload = []
                    for rec in records:
                        prepared_meta[rec["case_id"]] = rec
                        reg_payload.append({
                            "case_id": rec["case_id"],
                            "asm_path": str((candidates_root / rec["case_id"] / rec["asm"]).resolve()),
                            "family": "cascade",
                            "preprocess": "none",
                        })
                    t0 = perf_counter()
                    reg_resp = advisor_ctx.register(reg_payload)
                    timing["register_seconds"] += perf_counter() - t0
                    timing["excluded_candidates"] += len(reg_resp["excluded"])

                    t0 = perf_counter()
                    dec = advisor_ctx.propose()
                    timing["propose_seconds"] += perf_counter() - t0
                    if "stop" in dec:
                        print(f"{dut_id} {method}: advisor stop={dec['stop']} at step {step}", flush=True)
                        break
                    case_id = dec["case_id"]
                    meta = prepared_meta[case_id]
                    seed = meta["seed"]
                else:
                    seed = next_seed
                    next_seed += 1
                    t0 = perf_counter()
                    meta = _generate_one_worker((name, recipe, seed, str(candidates_root / f"seed-{seed}"), str(candidates_root)))
                    timing["gen_wall_seconds"] += perf_counter() - t0
                    timing["generated_candidates"] += 1
                    case_id = meta["case_id"]
                    prepared_meta[case_id] = meta

                case_dir = candidates_root / case_id
                test_name = f"{TEST_NAME}_{method}_{seed}_{uuid4().hex[:8]}"
                measurement = receipts.start(run_root, case_dir, case_id, seed)
                t0 = perf_counter()
                try:
                    result = _simulate_prepared(
                        target, name, case_dir, meta, simv, coverage, args.max_cycles, test_name
                    )
                    sim_status = "passed" if result["status"] == "pass" and "coverage" in result else "failed"
                except (OSError, ValueError, RuntimeError, AssertionError, subprocess.SubprocessError) as error:
                    result = {"status": "fail", "error": str(error) or type(error).__name__}
                    write_json(case_dir / "result.json", {"dut": name, "seed": seed, "recipe": recipe, **result})
                    sim_status = "failed"
                    print(f"{dut_id} {method} step={step} {case_id} FAIL: {result['error']}", file=sys.stderr, flush=True)
                timing["vcs_wall_seconds"] += perf_counter() - t0

                bitmap = case_dir / result["coverage"]["bitmap"] if "coverage" in result else None
                final_status = receipts.finish(measurement, case_dir, sim_status, bitmap)
                if advisor_ctx is not None:
                    t0 = perf_counter()
                    obs = advisor_ctx.observe(
                        case_id,
                        final_status,
                        bitmap if final_status == "passed" else None,
                    )
                    timing["observe_seconds"] += perf_counter() - t0
                    if step % 10 == 0 or step == args.budget or step <= 5:
                        pct = obs.get("covered_pct", {})
                        print(
                            f"{dut_id} {method} [{step}/{args.budget}] {case_id} ({final_status}) "
                            f"L={pct.get('line', 0):.2f}% B={pct.get('branch', 0):.2f}% "
                            f"C={pct.get('condition', 0):.2f}% T={pct.get('toggle', 0):.2f}%",
                            flush=True,
                        )
                else:
                    if step % 10 == 0 or step == args.budget or step <= 5:
                        print(f"{dut_id} {method} [{step}/{args.budget}] {case_id} ({final_status})", flush=True)

                completed.append({"step": step, "case_id": case_id, "seed": seed, "status": final_status})
                write_json(
                    state_file,
                    {
                        "next_seed": next_seed,
                        "completed": completed,
                        "prepared_meta": prepared_meta,
                        "timing": timing,
                    },
                )

            if advisor_ctx is not None:
                timing["advisor_stats"] = advisor_ctx.stats()
            write_json(batch_dir / "timing-breakdown.json", timing)
        finally:
            if gen_pool is not None:
                gen_pool.shutdown(wait=True, cancel_futures=True)
            if advisor_ctx is not None:
                advisor_ctx.close()
    return 0


def main():
    parser = argparse.ArgumentParser(description="Run Cascade vanilla or PreCov-enhanced convergence campaign")
    parser.add_argument("dut", choices=TARGETS)
    parser.add_argument("--experiment-root", type=Path, required=True)
    parser.add_argument("--campaign-seed", type=int, default=911)
    parser.add_argument("--seed-start", type=int, default=911000)
    parser.add_argument("--budget", type=int, required=True)
    parser.add_argument("--reuse-build-from", type=Path)
    parser.add_argument("--max-cycles", type=int, default=200_000)
    parser.add_argument("--simv-wall-seconds", type=int, default=180)
    parser.add_argument("--workspace", type=Path, default=CASCADE.parents[1])
    parser.add_argument("--precov-advisor", action="store_true")
    parser.add_argument("--oversample", type=int, default=8)
    parser.add_argument("--gen-workers", type=int, default=4)
    parser.add_argument("--graph-workers", type=int, default=4)
    parser.add_argument("--device", default="cuda")
    parser.add_argument("--corpus", type=Path)
    parser.add_argument("--checkpoint", type=Path)
    parser.add_argument("--use-root-target", action="store_true")
    parser.add_argument("--active-limit", type=int)
    parser.add_argument("--rotation-window", type=int, default=10)
    parser.add_argument("--reference-limit", type=int, default=8)
    parser.add_argument("--entropy-weight", type=float, default=0.1)
    args = parser.parse_args()
    raise SystemExit(run_campaign(args))


if __name__ == "__main__":
    main()
