import hashlib
import json
import lzma
import os
import struct
import sys
from pathlib import Path

from .native_vcs import command


METRICS = "line+branch+cond+tgl+fsm"
TEST_NAME = "cascade"
BITMAP_HEADER = struct.Struct(">8s32sQ")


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


def bitmap_summary(points: Path, bitmap: Path) -> dict:
    with lzma.open(points, "rt", encoding="utf-8") as stream:
        index = json.loads(stream.readline())
    with lzma.open(bitmap, "rb") as stream:
        header = stream.read(BITMAP_HEADER.size)
        if len(header) != BITMAP_HEADER.size:
            raise ValueError(f"Truncated coverage vector: {bitmap}")
        magic, build_id, width = BITMAP_HEADER.unpack(header)
        payload = stream.read((width + 7) // 8 + 1)
    value = int.from_bytes(payload, "big")
    if (magic != b"C910HIT\x01" or build_id.hex() != index["build_id"] or
            width != index["bit_count"] or len(payload) != (width + 7) // 8 or
            value.bit_length() > width or not value):
        raise ValueError(f"Invalid or empty coverage vector: {bitmap}")
    return {"build_id": build_id.hex(), "point_count": width, "hits": bin(value).count("1")}


class Coverage:
    def __init__(self, workspace: Path, dut: str, build_dir: Path, simv: Path):
        self.dut = dut
        self.build_dir = build_dir
        self.simv = simv
        self.vdb = build_dir / "coverage.vdb"
        self.points = build_dir / "points.xz"
        self.indexer = workspace / "openc910/smart_run/vcs_coverage/index.py"
        self.codec_dir = self.indexer.parent
        self.env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        if dut == "rocket":
            self.env["PYTHONPATH"] = os.pathsep.join(map(str, (self.indexer.parent, workspace / "rocket-chip/scripts")))
            self.indexer = Path(__file__).with_name("rocket_index.py")
        elif dut == "e603":
            self.indexer = workspace / "e603_hbird/vsim/vcs_coverage/index.py"

    def validate_layout(self) -> None:
        if not self.points.is_file():
            return
        script = (
            "import sys; from pathlib import Path; from vdb import Vdb; "
            "print(Vdb(Path(sys.argv[1])).fingerprint())"
        )
        log = self.build_dir / "coverage-resume.log"
        env = dict(self.env, PYTHONPATH=str(self.codec_dir))
        command([sys.executable, "-c", script, self.vdb], self.build_dir, log, 30, env)
        layout = log.read_text().strip()
        if self.dut == "e603":
            layout = hashlib.sha256(f"e630-vdb-v1:{layout}".encode()).hexdigest()
        with lzma.open(self.points, "rt", encoding="utf-8") as stream:
            if layout != json.loads(stream.readline())["layout_id"]:
                raise ValueError(f"Point table does not match saved VDB: {self.vdb}")

    def capture(self, case_dir: Path, test_name: str) -> dict:
        if not self.points.exists():
            index_flags = ["--test", test_name] if self.dut == "e603" else []
            command([sys.executable, self.indexer, "index", self.vdb, self.points, "--simv", self.simv, *index_flags],
                    self.build_dir, self.build_dir / "coverage-index.log", 600, self.env)
        bitmap = case_dir / "hits.bin"
        command([sys.executable, self.indexer, "capture", self.points, self.vdb, test_name, bitmap],
                case_dir, case_dir / "coverage-capture.log", 600, self.env)
        return {"vdb": os.path.relpath(self.vdb, case_dir), "points": os.path.relpath(self.points, case_dir),
                "bitmap": bitmap.name, "test": test_name, **bitmap_summary(self.points, bitmap)}

    def merge(self, batch_dir: Path, bitmaps: list[Path]) -> dict:
        merged = batch_dir / "merged-hits.bin"
        command([sys.executable, self.indexer, "merge", self.points, merged, *bitmaps],
                batch_dir, batch_dir / "coverage-merge.log", 600, self.env)
        return {"vdb": os.path.relpath(self.vdb, batch_dir), "points": os.path.relpath(self.points, batch_dir),
                "bitmap": merged.name, **bitmap_summary(self.points, merged)}
