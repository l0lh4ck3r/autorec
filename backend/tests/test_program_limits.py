"""A program's rate limit holds across its scans, and half an IP address never becomes a scope.
No network: the module lists are fakes."""
import asyncio

import pytest

from app.core.module import ReconModule
from app.core.program import Program, load_program
from app.db.database import Database
from app.db.repository import Repository
from app.services import scan_service


def _overlap(tmp_path, monkeypatch, targets, rate_limit, active=True, patience=500):
    """Runs one scan per target at once. Returns the most that were in a module together."""
    running, peak = [], []

    class Probe(ReconModule):
        name, dependencies, timeout = "probe", [], None

        async def run(self, context):
            running.append(1)
            peak.append(len(running))
            for _ in range(patience):  # leave early once the other scan has joined
                if max(peak) > 1:
                    break
                await asyncio.sleep(0.01)
            running.pop()
            return {}
    Probe.active = active
    monkeypatch.setattr(scan_service, "load_modules", lambda profile: [Probe()])
    monkeypatch.setattr(scan_service, "OUTPUT_DIR", str(tmp_path / "out"))
    monkeypatch.setattr(scan_service, "load_program",
                        lambda t: Program(target=t, in_scope=[t], rate_limit=rate_limit))

    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        try:
            repo = Repository(db)
            ids = [await repo.create_scan(t, "quick") for t in targets]
            await asyncio.gather(*(scan_service.run_scan(scan_id=i, target=t, profile="quick", repository=repo)
                                   for i, t in zip(ids, targets)))
            return [(await repo.get_scan(i))["status"] for i in ids]
        finally:
            await db.close()
    statuses = asyncio.run(go())
    assert statuses == ["completed"] * len(targets)
    return max(peak)


def test_two_scans_of_a_rate_limited_program_take_turns(tmp_path, monkeypatch):
    # the first scan holds its slot for 0.5 s: time enough for the second to barge in if it could
    assert _overlap(tmp_path, monkeypatch, ["limited.com", "limited.com"], rate_limit=5, patience=50) == 1


@pytest.mark.parametrize("targets,rate,active", [
    (["free.com", "free.com"], None, True),       # no limit
    (["one.com", "two.com"], 5, True),            # different programs
    (["passive.com", "passive.com"], 5, False),   # nothing sent to the target
])
def test_other_scans_still_run_together(tmp_path, monkeypatch, targets, rate, active):
    assert _overlap(tmp_path, monkeypatch, targets, rate, active) == 2


@pytest.mark.parametrize("shortened", ["1.1", "0.1", "216.34", "169.254", "168.1.1"])
def test_a_shortened_ip_target_gets_no_default_scope(tmp_path, shortened):
    program = load_program(shortened, tmp_path)
    assert program.in_scope == []
    assert not program.allows("192.168.1.1") and not program.allows("127.0.0.1")


@pytest.mark.parametrize("bad", ["1.1", "216.34", "168.1.1"])
def test_a_shortened_ip_is_not_accepted_as_a_target(bad):
    with pytest.raises(ValueError):
        scan_service.validate_target(bad)


def test_real_targets_are_still_accepted():
    for good in ("example.com", "93.184.216.34", "10.example.com"):
        assert scan_service.validate_target(good) == good
