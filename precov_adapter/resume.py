import hashlib
import json
import lzma
import os
import tempfile
from pathlib import Path
from uuid import uuid4

from .coverage import bitmap_summary


INTEGER_RECIPE = "integer"
ISA_RECIPE = "isa-random"
UPSTREAM_RECIPE = "upstream-random"
PRIVILEGED_RECIPE = "upstream-privileged"
DELEGATION_RECIPE = "upstream-delegation"
PRIVILEGED_RECIPES = (PRIVILEGED_RECIPE, DELEGATION_RECIPE)


def read_json(path: Path):
    return json.loads(path.read_text())


def write_json(path: Path, value):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        pending = Path(stream.name)
        try:
            stream.write(json.dumps(value, indent=2) + "\n")
            stream.close()
            pending.replace(path)
        finally:
            pending.unlink(missing_ok=True)


def load_batch(batch_dir, dut, seeds, max_cycles):
    checkpoint = batch_dir / "checkpoint.json"
    previous = batch_dir / "batch.json"
    if checkpoint.is_file():
        state = read_json(checkpoint)
        if state["version"] != 1 or state["dut"] != dut or not state["coverage"]:
            raise ValueError(f"Incompatible coverage checkpoint: {checkpoint}")
    elif previous.is_file():
        summary = read_json(previous)
        if summary["dut"] != dut:
            raise ValueError(f"Batch belongs to {summary['dut']}: {previous}")
        state = {"seeds": [case["seed"] for case in summary["cases"]],
                 "recipe": summary.get("recipe", INTEGER_RECIPE)}
    else:
        if not (batch_dir / f"precov-{dut}/meta/cfg.json").is_file():
            raise ValueError(f"No Cascade batch for {dut}: {batch_dir}")
        state = {}
    saved_seeds = state.get("seeds", [])
    if seeds and saved_seeds and set(seeds) != set(saved_seeds):
        raise ValueError("Specified seeds must match the saved batch")
    recipe = state.get("recipe", INTEGER_RECIPE)
    if recipe not in (INTEGER_RECIPE, ISA_RECIPE, UPSTREAM_RECIPE, *PRIVILEGED_RECIPES):
        raise ValueError(f"Unsupported saved batch recipe: {recipe}")
    return (saved_seeds or seeds, max_cycles or state.get("max_cycles", 200_000), state.get("simv_sha256"),
            recipe, state.get("build_dir", "vcs"))


def executable_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def find_build(build_dir, recorded_hash):
    simvs = [path for path in (build_dir / "simv", build_dir / "build/simv") if path.is_file()]
    if len(simvs) > 1:
        raise ValueError(f"Multiple simv executables in {build_dir}")
    if simvs:
        simv = simvs[0]
        has_build = (os.access(simv, os.X_OK) and simv.with_suffix(".daidir").is_dir()
                     and (build_dir / "coverage.vdb/snps/coverage/db/shape").is_dir())
        if has_build:
            digest = executable_hash(simv)
            points = build_dir / "points.xz"
            if recorded_hash and digest != recorded_hash:
                raise ValueError(f"Saved simv hash differs: {simv}")
            if points.is_file():
                with lzma.open(points, "rt", encoding="utf-8") as stream:
                    index = json.loads(stream.readline())
                identity = json.dumps([index["version"], index["layout_id"], digest], separators=(",", ":"))
                if hashlib.sha256(identity.encode()).hexdigest() != index["build_id"]:
                    raise ValueError(f"Point table does not match saved simv: {points}")
            return simv, digest
    if recorded_hash or (build_dir / "points.xz").exists():
        raise ValueError(f"Saved coverage build is incomplete: {build_dir}")
    if build_dir.exists():
        archive(build_dir)
    return None, None


def archive(path):
    path.rename(path.with_name(f"{path.name}.previous-{uuid4().hex[:12]}"))


def completed_case(case_dir, dut, seed, coverage, test_name, recipe):
    try:
        result = read_json(case_dir / "result.json")
        if result["status"] != "pass" or result["dut"] != dut or result["seed"] != seed or result["mismatches"]:
            return None
        if result.get("recipe", INTEGER_RECIPE) != recipe:
            return None
        if recipe in PRIVILEGED_RECIPES:
            expected_cause = result["expected_mcause"]
            if dut == "e603" and (result["expected_m_traps"] != result["observed_m_traps"]
                                  or not isinstance(result["final_mcause"], int)):
                return None
            if result["privilege"] == "msu" and (expected_cause not in (0, 8, 9)
                                                  or result["observed_mcause"] != expected_cause):
                return None
            if recipe == DELEGATION_RECIPE and result["privilege"] == "msu":
                expected_scause = result["expected_scause"]
                if expected_scause not in (0, 8) or result["observed_scause"] != expected_scause:
                    return None
        recorded = result["coverage"]
        recorded_test = recorded["test"]
        if recorded_test != test_name and not recorded_test.startswith(f"{test_name}_retry_"):
            return None
        if recorded["bitmap"] != "hits.bin":
            return None
        summary = bitmap_summary(coverage.points, case_dir / "hits.bin")
        if all(recorded[key] == value for key, value in summary.items()):
            return result
    except (OSError, ValueError, KeyError, TypeError, AttributeError, EOFError, lzma.LZMAError):
        pass
    return None
