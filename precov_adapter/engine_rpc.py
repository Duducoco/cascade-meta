"""Long-lived stdio JSON-Lines RPC worker for Cascade candidate generation and VCS simulation."""

import argparse
from concurrent.futures import ProcessPoolExecutor
import importlib
import os
from pathlib import Path
import subprocess
import sys
from time import perf_counter
from uuid import uuid4

from .__main__ import CASCADE, TARGETS, UPSTREAM_RECIPES, UPSTREAM_RECIPE, setup_run
from .coverage import TEST_NAME, Coverage
from .precov_enhanced import _generate_one_worker, _simulate_prepared
from .resume import find_build, read_json, write_json

sys.path.insert(0, str(CASCADE.parents[1] / "dv/convergence"))
from stdio_rpc import isolated_rpc_stdout, serve_stdio_rpc  # noqa: E402


def main():
    with isolated_rpc_stdout() as rpc_out:
        parser = argparse.ArgumentParser(description="Cascade RPC worker for MultiFuzz orchestrator")
        parser.add_argument("dut", choices=TARGETS)
        parser.add_argument("--work-dir", type=Path, required=True)
        parser.add_argument("--reuse-build-from", type=Path, required=True)
        parser.add_argument("--recipe", choices=UPSTREAM_RECIPES, default=UPSTREAM_RECIPE)
        parser.add_argument("--case-prefix", default="cas")
        parser.add_argument("--max-cycles", type=int, default=200_000)
        parser.add_argument("--simv-wall-seconds", type=int, default=180)
        parser.add_argument("--gen-workers", type=int, default=2)
        parser.add_argument("--workspace", type=Path, default=CASCADE.parents[1])
        args = parser.parse_args()

        workspace = args.workspace.resolve(strict=True)
        work_dir = args.work_dir.resolve()
        work_dir.mkdir(parents=True, exist_ok=True)
        candidates_root = work_dir / "candidates"
        candidates_root.mkdir(exist_ok=True)

        target = importlib.import_module(f".{args.dut}", __package__)
        recipe = args.recipe
        case_prefix = args.case_prefix
        setup_run(target, work_dir, recipe)

        build_dir = work_dir / "vcs"
        if not build_dir.exists():
            prev_dir = args.reuse_build_from.resolve(strict=True)
            prev_ckpt = read_json(prev_dir / "checkpoint.json")
            prev_vcs = prev_dir / prev_ckpt["build_dir"]
            simv, _ = find_build(prev_vcs, prev_ckpt["simv_sha256"])
            if simv is None:
                raise ValueError(f"Incomplete Cascade build: {prev_vcs}")
            build_dir.symlink_to(prev_vcs.resolve(), target_is_directory=True)
        simv, _ = find_build(build_dir, None)
        if simv is None:
            raise ValueError(f"Missing simv in {build_dir}")
        coverage = Coverage(workspace, args.dut, build_dir, simv)
        coverage.index()

        os.environ["PRECOV_CONVERGENCE"] = "1"
        os.environ["PRECOV_CONVERGENCE_RUN"] = str(work_dir)
        os.environ["PRECOV_SIMV_WALL_SECONDS"] = str(args.simv_wall_seconds)
        os.environ["PRECOV_VCS_CAPTURE_CACHE"] = "1"

        pool = ProcessPoolExecutor(max_workers=max(1, args.gen_workers)) if args.gen_workers > 1 else None

        def dispatch(req: dict) -> dict:
            cmd = req["cmd"]
            if cmd == "ping":
                return {"ok": True, "points": str(coverage.points.resolve())}
            if cmd == "generate":
                seeds = req["seeds"]
                t0 = perf_counter()
                tasks = [
                    (args.dut, recipe, int(s), str(candidates_root / f"seed-{int(s)}"), str(candidates_root))
                    for s in seeds
                ]
                records = list(pool.map(_generate_one_worker, tasks)) if (pool and len(tasks) > 1) else [
                    _generate_one_worker(t) for t in tasks
                ]
                out_items = []
                for rec in records:
                    cdir = candidates_root / f"seed-{rec['seed']}"
                    out_items.append({
                        "case_id": f"{case_prefix}_{rec['seed']}",
                        "seed": rec["seed"],
                        "candidate_dir": str(cdir.resolve()),
                        "asm_path": str((cdir / rec["asm"]).resolve()),
                        "preprocess": "none",
                    })
                return {"ok": True, "candidates": out_items, "seconds": perf_counter() - t0}
            if cmd == "simulate":
                seed = int(req["seed"])
                cdir = Path(req["candidate_dir"]).resolve(strict=True)
                meta = read_json(cdir / "candidate.json")
                test_name = f"{TEST_NAME}_mf_{seed}_{uuid4().hex[:8]}"
                t0 = perf_counter()
                try:
                    res = _simulate_prepared(target, args.dut, cdir, meta, simv, coverage, args.max_cycles, test_name)
                    passed = res["status"] == "pass" and "coverage" in res
                    hits = str((cdir / res["coverage"]["bitmap"]).resolve()) if passed else None
                    err = None if passed else str(res.get("mismatches") or res.get("coverage_error") or "fail")
                except (OSError, ValueError, RuntimeError, AssertionError, subprocess.SubprocessError) as exc:
                    passed, hits, err = False, None, f"{type(exc).__name__}: {exc}"
                    write_json(cdir / "result.json", {"dut": args.dut, "seed": seed, "recipe": recipe, "status": "fail", "error": err})
                return {
                    "ok": True,
                    "status": "passed" if passed else "failed",
                    "output_dir": str(cdir),
                    "hits_path": hits,
                    "error": err,
                    "seconds": perf_counter() - t0,
                }
            if cmd == "shutdown":
                return {"ok": True, "shutdown": True}
            return {"ok": False, "error": f"Unknown cmd: {cmd}"}

        try:
            serve_stdio_rpc(dispatch, rpc_out=rpc_out)
        finally:
            if pool is not None:
                pool.shutdown(wait=True, cancel_futures=True)


if __name__ == "__main__":
    main()
