import index
from vcs_index import rocket_toggle_runs
from vdb import POINTS, Vdb


ROCKET_SCOPE = "PreCovRocketDriver.harness.ldut"


class ScopedRocketVdb(Vdb):
    def layout(self):
        for metric, instance, module, checksum, points in super().layout():
            if instance == ROCKET_SCOPE or instance.startswith(f"{ROCKET_SCOPE}."):
                yield metric, instance, module, checksum, points


if __name__ == "__main__":
    POINTS["toggle"] = rocket_toggle_runs
    index.Vdb = ScopedRocketVdb
    index.main()
