"""Track-level pytest configuration for `exposure`."""
from __future__ import annotations

import importlib
import pathlib
import sys
import time
from types import SimpleNamespace

import httpx
import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import fixtures as fx  # noqa: E402
from harness import control  # noqa: E402
from harness.http import Api, assert_status, new_key  # noqa: E402

pytest_plugins = ["harness.plugin"]
REQUEST_LIMIT = 1.0     # spec §2


def world(stage: int = 1):
    """The simulator of a stage, `test/world_<stage>.py`."""
    return importlib.import_module(f"world_{stage}")


@pytest.fixture
def client(base_url):
    """Factory for API clients held to the spec's 1 s limit, closed at teardown."""
    made = []

    def _client(token=None):
        made.append(Api(base_url, token=token, timeout=REQUEST_LIMIT))
        return made[-1]

    yield _client
    for one in made:
        one.close()


@pytest.fixture
def service(base_url):
    """The service as the simulator plays against it."""
    http = world().Http(base_url)
    yield http
    http.close()


class NoFleet:  # pylint: disable=too-few-public-methods
    """Stands in for a fleet whose reset was refused: the check fails when it first uses the
    fleet, as a failed check and not as a broken fixture."""

    def __init__(self, why: str):
        self.__dict__["why"] = why

    def __getattr__(self, name):
        raise AssertionError(self.__dict__["why"])


@pytest.fixture
def fleet(reset, client):
    """The small fleet, reset, with a client per caller: `feed`, `scanner`, `ops`, and
    `team(team_id)`."""
    body = fx.fleet()
    refused = reset(body, raw=True)
    if refused.status_code != 204:
        return NoFleet(f"POST /_test/reset answered {refused.status_code} "
                       f"{refused.text[:200]} to {body}")
    teams = {t["team_id"]: client(t["token"]) for t in body["teams"]}
    return SimpleNamespace(body=body, feed=client(fx.FEED), scanner=client(fx.SCANNER),
                           ops=client(fx.OPS), team=teams.__getitem__)


@pytest.fixture
def post():
    """POST as `caller` with a fresh idempotency key (or `key`). Returns the response."""
    def _post(caller, path, body, key=None):
        return caller.post(path, json=body, idempotency_key=new_key() if key is None else key)
    return _post


@pytest.fixture
def restart(request, base_url):
    """Kill the service's container and wait until it answers again."""
    def _restart():
        folder = request.config.getoption("--control-dir")
        if not folder:
            pytest.fail("this check restarts the service: run it through `python -m harness`")
        control.request(folder)
        deadline = time.monotonic() + 60      # spec §2: start to first healthy response
        while True:
            try:
                if httpx.get(f"{base_url}/health", timeout=5).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            assert time.monotonic() < deadline, "no /health 60 s after a restart"
            time.sleep(0.25)
    return _restart


@pytest.fixture
def previous(request):
    """The preceding stage's service, as the simulator plays against it."""
    url = request.config.getoption("--previous-base-url")
    if not url:
        pytest.fail("upgrade checks need the preceding stage: use harness run --repo --stage N, "
                    "or supply --previous-base-url")
    http = world().Http(url)
    yield http
    http.close()


@pytest.fixture
def upgraded(previous, service):
    """Play the first `stop` days of a quarter against the preceding stage's service under
    that stage's world, then move its export into this one. Returns the world, now playing
    against this service."""
    def _upgraded(quarter, stage, stop):
        played = world(stage - 1).World(quarter, previous, stage - 1)
        for _ in range(stop):
            played.step()
        document = assert_status(previous.client.get("/_test/export", timeout=10), 200).json()
        assert_status(service.client.post("/_test/import", json=document, timeout=10), 204)
        played.service = service
        return played
    return _upgraded


@pytest.fixture
def dashboard(page, tid):
    """Open the dashboard with a token and wait for it to show the fleet or an error."""
    def _dashboard(token):
        page.goto("/dashboard")
        page.fill(tid("dashboard-token"), token)
        page.click(tid("dashboard-open"))
        either = f"{tid('summary-day')}:visible, {tid('dashboard-error')}:visible"
        page.locator(either).first.wait_for()
        return page
    return _dashboard


@pytest.fixture
def act(fleet, post):
    """One call per kind of request, each returning the response, with the small fleet's
    callers and fresh keys: `release(version, day, package)`, `advise(advisory_id, day,
    **fields)`, `flag(advisory_id, day)`, `scan(deployment_id, day, **{package: version})`,
    `plan(day, slots)`."""
    def advise(advisory_id="A1", day=0, **changes):
        body = {"advisory_id": advisory_id, "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 50, "likelihood": 100, "day": day}
        return post(fleet.feed, "/advisories", {**body, **changes})

    def scan(deployment_id, day=0, **running):
        packages = [{"package": p, "version": v} for p, v in sorted(running.items())]
        return post(fleet.scanner, f"/deployments/{deployment_id}/scans",
                    {"day": day, "packages": packages})

    return SimpleNamespace(
        release=lambda version, day=0, package="libz": post(
            fleet.feed, "/releases", {"package": package, "version": version, "day": day}),
        advise=advise, scan=scan,
        flag=lambda advisory_id="A1", day=0: post(
            fleet.feed, f"/advisories/{advisory_id}/exploited", {"day": day}),
        plan=lambda day=0, slots=1: post(fleet.ops, "/plans", {"day": day, "slots": slots}))
