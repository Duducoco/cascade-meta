import os
import sys
from pathlib import Path

from .native_vcs import command

_WORKSPACE = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(_WORKSPACE / "dv/vcs"))
from codec import bitmap_summary  # noqa: E402


METRICS = "line+branch+cond+tgl+fsm"
TEST_NAME = "cascade"
PROFILE_BY_DUT = {
    "rocket": "rocket-cascade",
    "e603": "e603",
    "c910": "c910",
    "vexriscv": "VexRiscv",
    "VexRiscv": "VexRiscv",
}


def compile_flags(run_dir: Path, enabled: bool, scope: str = "") -> list[str]:
    if not enabled:
        return []
    flags = ["-cm", METRICS, "-cm_dir", str(run_dir / "coverage.vdb")]
    if scope:
        hierarchy = run_dir / "coverage.hier"
        hierarchy.write_text(f"+tree {scope}\n")
        flags.extend(["-cm_hier", str(hierarchy)])
    return flags


def runtime_flags(run_dir: Path, enabled: bool, *, test_name: str = TEST_NAME) -> list[str]:
    if not enabled:
        return []
    return ["-cm", METRICS, "-cm_dir", str(run_dir / "coverage.vdb"),
            "-cm_name", test_name, "-cm_log", "/dev/null"]


class Coverage:
    def __init__(self, workspace: Path, dut: str, build_dir: Path, simv: Path):
        self.dut = dut
        self.profile = PROFILE_BY_DUT.get(dut, "default")
        self.build_dir = build_dir
        self.simv = simv
        self.vdb = build_dir / "coverage.vdb"
        self.points = build_dir / "points.xz"
        self.indexer = workspace / "dv/vcs/codec/index.py"
        self.cache = build_dir / ".capture-index.json"
        self.env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")

    def _cmd(self, *args) -> list:
        return [sys.executable, self.indexer, "--profile", self.profile, *args]

    def validate_layout(self) -> None:
        if not self.points.is_file():
            return
        command(self._cmd("check-layout", self.points, self.vdb),
                self.build_dir, self.build_dir / "coverage-resume.log", 30, self.env)

    def index(self, test_name: str = TEST_NAME) -> None:
        if not self.points.exists():
            index_flags = ["--test", test_name] if self.dut == "e603" else []
            command(self._cmd("index", self.vdb, self.points, "--simv", self.simv, *index_flags),
                    self.build_dir, self.build_dir / "coverage-index.log", 600, self.env)

    def capture(self, case_dir: Path, test_name: str) -> dict:
        self.index(test_name)
        bitmap = case_dir / "hits.bin"
        cache_flags = ["--cache", self.cache] if os.environ.get("PRECOV_VCS_CAPTURE_CACHE", "1") == "1" else []
        command(self._cmd("capture", self.points, self.vdb, test_name, bitmap, *cache_flags),
                case_dir, case_dir / "coverage-capture.log", 600, self.env)
        return {"vdb": os.path.relpath(self.vdb, case_dir), "points": os.path.relpath(self.points, case_dir),
                "bitmap": bitmap.name, "test": test_name, **bitmap_summary(self.points, bitmap)}

    def merge(self, batch_dir: Path, bitmaps: list[Path]) -> dict:
        merged = batch_dir / "merged-hits.bin"
        command(self._cmd("merge", self.points, merged, *bitmaps),
                batch_dir, batch_dir / "coverage-merge.log", 600, self.env)
        return {"vdb": os.path.relpath(self.vdb, batch_dir), "points": os.path.relpath(self.points, batch_dir),
                "bitmap": merged.name, **bitmap_summary(self.points, merged)}
