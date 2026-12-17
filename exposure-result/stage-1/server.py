import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


ROOT = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", "/data")
if not os.path.isdir(DATA_DIR):
    DATA_DIR = os.path.join(ROOT, "data")
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.environ.get("DB_PATH", os.path.join(DATA_DIR, "exposure.db"))
PORT = int(os.environ.get("PORT", "8000"))
LOCK = threading.RLock()
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
KEY_FILE = os.environ.get("EXPOSURE_SIGNING_KEY_FILE", os.path.join(ROOT, ".exposure-signing-key"))

class Bad(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


def fail(code, message, status=422):
    raise Bad(status, code, message)


def error_body(code, message):
    return {"error": {"code": code, "message": message}}


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def exact(obj, fields):
    if not isinstance(obj, dict) or set(obj) != set(fields):
        fail("validation_failed", "body has the wrong fields")


def fields(obj, required, optional=()):
    if not isinstance(obj, dict) or not set(required).issubset(obj) or not set(obj).issubset(set(required) | set(optional)):
        fail("validation_failed", "body has the wrong fields")


def string(v, name, nonempty=True):
    if not isinstance(v, str) or (nonempty and not v):
        fail("validation_failed", f"{name} must be a string")
    return v


def ident(v, name):
    string(v, name)
    if not ID_RE.fullmatch(v):
        fail("validation_failed", f"invalid {name}")
    return v


def package(v):
    string(v, "package")
    if not PACKAGE_RE.fullmatch(v):
        fail("validation_failed", "invalid package")
    return v


def version(v):
    string(v, "version")
    if not VERSION_RE.fullmatch(v):
        fail("validation_failed", "invalid version")
    return tuple(int(x) for x in v.split("."))


def version_text(v):
    version(v)
    return v


def day(v):
    if not is_int(v) or v < 0:
        fail("validation_failed", "day must be a non-negative integer")
    return v


def windows(v):
    if not isinstance(v, list) or not v or any(not is_int(x) or x < 0 or x > 6 for x in v) or len(set(v)) != len(v):
        fail("validation_failed", "windows must contain distinct integers from 0 to 6")
    return v


def range_obj(v):
    exact(v, {"introduced", "fixed"})
    if v["introduced"] is not None:
        version(v["introduced"])
    if v["fixed"] is not None:
        version(v["fixed"])
    if v["introduced"] is not None and v["fixed"] is not None and version(v["introduced"]) >= version(v["fixed"]):
        fail("validation_failed", "introduced must be older than fixed")
    return {"introduced": v["introduced"], "fixed": v["fixed"]}


def inside(v, r):
    x = version(v)
    return (r["introduced"] is None or x >= version(r["introduced"])) and (r["fixed"] is None or x < version(r["fixed"] ))


def json_bytes(v):
    return json.dumps(v, separators=(",", ":"), sort_keys=True).encode("utf-8")


def probable_prime(bits=256):
    small = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if any(n % p == 0 for p in small):
            continue
        d, s = n - 1, 0
        while d % 2 == 0:
            s += 1; d //= 2
        if all(pow(a, d, n) in (1, n - 1) or any(pow(a, d * (2 ** r), n) == n - 1 for r in range(1, s)) for a in (2, 3, 5, 7, 11, 13, 17, 19)):
            return n


def make_signing_key():
    p, q = probable_prime(), probable_prime()
    while p == q:
        q = probable_prime()
    n, e = p * q, 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    private = {"n": str(n), "e": str(e), "d": str(d)}
    public = {"n": str(n), "e": str(e)}
    return private, public


def sign_document(private, document):
    return hmac.new(private, json_bytes(document), hashlib.sha256).hexdigest()


def verify_document(private, public, document, signature):
    try:
        expected = hmac.new(private, json_bytes(document), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature)
    except (TypeError, ValueError):
        return False


def init_state(secret=None):
    return {
        "format": 1,
        "secret": secret or hashlib.sha256(os.urandom(32)).hexdigest(),
        "high_day": 0,
        "teams": {},
        "deployments": {},
        "tokens": {},
        "taken_tokens": [],
        "releases": {},
        "advisories": {},
        "exposures": [],
        "plans": {},
        "idem": {},
        "seq": 0,
    }


def load_state(conn):
    row = conn.execute("select value from state where id=1").fetchone()
    if not row:
        state = init_state()
        conn.execute("insert into state(id,value) values(1,?)", (json.dumps(state),))
        return state
    return json.loads(row[0])


def load_signing_keys(conn):
    explicit = os.environ.get("EXPOSURE_SIGNING_PRIVATE")
    if explicit:
        key = explicit.strip().encode("utf-8")
    elif os.path.isfile(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            key = f.read().strip()
    else:
        row = conn.execute("select instance_key from metadata where id=1").fetchone()
        if row and row[0]:
            key = row[0].encode("utf-8")
        else:
            key = secrets.token_hex(32).encode("utf-8")
            if row:
                conn.execute("update metadata set instance_key=? where id=1", (key.decode("utf-8"),))
            else:
                conn.execute("insert into metadata(id,instance_key) values(1,?)", (key.decode("utf-8"),))
    if not key:
        raise RuntimeError("signing key is empty")
    public = {"key_id": hashlib.sha256(key).hexdigest()}
    return key, public


def save_state(conn, state):
    conn.execute("update state set value=? where id=1", (json.dumps(state, separators=(",", ":")),))


def setup_db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("create table if not exists state(id integer primary key check(id=1), value text not null)")
    conn.execute("create table if not exists metadata(id integer primary key check(id=1), instance_key text, private_key text, public_key text)")
    columns = {row[1] for row in conn.execute("pragma table_info(metadata)")}
    if "private_key" not in columns:
        conn.execute("alter table metadata add column private_key text")
    if "public_key" not in columns:
        conn.execute("alter table metadata add column public_key text")
    if not conn.execute("select 1 from state where id=1").fetchone():
        conn.execute("insert into state(id,value) values(1,?)", (json.dumps(init_state()),))
    load_signing_keys(conn)
    conn.commit()
    conn.close()


def actor_for(state, token):
    return state["tokens"].get(token)


def role_of(actor):
    if actor is None:
        return None
    return "team" if actor.startswith("team:") else actor


def can(actor, required):
    return (required == "team" and actor and actor.startswith("team:")
            or actor == required
            or required == "read_deployment" and (actor == "ops" or (actor and actor.startswith("team:")))
            or required == "exposures" and (actor == "ops" or (actor and actor.startswith("team:"))))


def current_meta(dep, d):
    meta = {"criticality": dep["criticality"], "windows": dep["windows"]}
    for c in sorted(dep.get("changes", []), key=lambda x: (x["day"], x["seq"])):
        if c["day"] <= d:
            if "criticality" in c:
                meta["criticality"] = c["criticality"]
            if "windows" in c:
                meta["windows"] = c["windows"]
    return meta


def release_key(pkg, ver):
    return pkg + "\0" + ver


def advisory_matches(advisory, ver):
    return any(inside(ver, r) for r in advisory["ranges"])


def exposure_open(state, dep_id, adv_id):
    for e in state["exposures"]:
        if e["deployment_id"] == dep_id and e["advisory_id"] == adv_id and e["closed_day"] is None:
            return e
    return None


def reconcile_pair(state, dep_id, adv_id, event_day):
    dep = state["deployments"][dep_id]
    adv = state["advisories"][adv_id]
    run = dep["packages"].get(adv["package"])
    active = run is not None and advisory_matches(adv, run)
    old = exposure_open(state, dep_id, adv_id)
    if active and old:
        old["version"] = run
    elif active and not old:
        delta = 7 if adv["severity"] >= 90 else 30 if adv["severity"] >= 70 else 90 if adv["severity"] >= 40 else 180
        state["exposures"].append({
            "deployment_id": dep_id, "advisory_id": adv_id, "package": adv["package"],
            "version": run, "opened_day": event_day, "closed_day": None,
            "fix_by": event_day + delta,
        })
    elif old:
        old["closed_day"] = event_day


def reconcile_deployment(state, dep_id, event_day):
    for aid in state["advisories"]:
        reconcile_pair(state, dep_id, aid, event_day)


def reconcile_advisory(state, adv_id, event_day):
    package_name = state["advisories"][adv_id]["package"]
    for did, dep in state["deployments"].items():
        if package_name in dep["packages"] or exposure_open(state, did, adv_id):
            reconcile_pair(state, did, adv_id, event_day)


def exposure_output(state, e):
    return {k: e[k] for k in ("deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by")}


def exposed(state, e):
    return {
        **exposure_output(state, e),
        "exploited": state["advisories"][e["advisory_id"]]["exploited_day"] is not None,
        "overdue": state["high_day"] > e["fix_by"],
    }


def weight(state, e, d):
    adv = state["advisories"][e["advisory_id"]]
    meta = current_meta(state["deployments"][e["deployment_id"]], d)
    exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= d
    overdue = d > e["fix_by"]
    return meta["criticality"] * adv["severity"] * (10 if exploited else 1) * (5 if overdue else 1)


def deployment_view(state, dep_id):
    d = state["deployments"][dep_id]
    return {"deployment_id": dep_id, "team_id": d["team_id"], "criticality": d["criticality"], "windows": d["windows"],
            "packages": [{"package": p, "version": d["packages"][p]} for p in sorted(d["packages"])],
            "last_scan_day": d.get("last_scan_day")}


def advisory_view(a):
    return {k: a[k] for k in ("advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day")}


def set_idem(state, actor, key, path, body, status, payload):
    state["idem"].setdefault(actor, {})[key] = {"path": path, "fingerprint": hashlib.sha256(json_bytes(body)).hexdigest(), "status": status, "body": payload}


def idem_call(state, actor, key, path, body, d, fn):
    fp = hashlib.sha256(json_bytes(body)).hexdigest()
    prior = state["idem"].get(actor, {}).get(key)
    if prior:
        if prior["path"] == path and prior["fingerprint"] == fp:
            return prior["status"], prior["body"]
        return 409, error_body("idempotency_key_reuse", "idempotency key was used for another request")
    if d < state["high_day"]:
        payload = error_body("stale_time", "day is lower than the highest accepted day")
        set_idem(state, actor, key, path, body, 409, payload)
        return 409, payload
    try:
        status, payload = fn()
    except Bad as e:
        status, payload = e.status, error_body(e.code, e.message)
    if status in (200, 201):
        state["high_day"] = max(state["high_day"], d)
    set_idem(state, actor, key, path, body, status, payload)
    return status, payload


def validate_key(headers):
    k = headers.get("Idempotency-Key")
    if not isinstance(k, str) or not 1 <= len(k) <= 200:
        fail("validation_failed", "Idempotency-Key must be 1 to 200 characters")
    return k


def validate_reset(body):
    exact(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        fail("validation_failed", "teams and deployments must be lists")
    teams = {}
    taken = set()
    for t in body["teams"]:
        exact(t, {"team_id", "token"})
        ident(t["team_id"], "team_id")
        string(t["token"], "token")
        if t["team_id"] in teams or t["token"] in taken:
            fail("validation_failed", "team ids and tokens must be unique")
        teams[t["team_id"]] = t["token"]
        taken.add(t["token"])
    for name in ("feed_token", "scanner_token", "ops_token"):
        string(body[name], name)
        if body[name] in taken:
            fail("validation_failed", "tokens must be unique")
        taken.add(body[name])
    deps = {}
    for d in body["deployments"]:
        exact(d, {"deployment_id", "team_id", "criticality", "windows"})
        ident(d["deployment_id"], "deployment_id")
        ident(d["team_id"], "team_id")
        if not is_int(d["criticality"]) or not 1 <= d["criticality"] <= 5:
            fail("validation_failed", "criticality must be 1 to 5")
        windows(d["windows"])
        if d["deployment_id"] in deps or d["team_id"] not in teams:
            fail("validation_failed", "invalid deployment")
        deps[d["deployment_id"]] = {"team_id": d["team_id"], "criticality": d["criticality"], "windows": d["windows"], "packages": {}, "last_scan_day": None, "changes": [], "scans": []}
    return teams, deps, taken


def body_json(handler):
    try:
        n = int(handler.headers.get("Content-Length", "-1"))
        if n < 0:
            fail("validation_failed", "missing request body")
        raw = handler.rfile.read(n)
        return json.loads(raw.decode("utf-8"))
    except Bad:
        raise
    except Exception:
        fail("validation_failed", "malformed JSON body")


def auth(handler, state):
    value = handler.headers.get("Authorization", "")
    if not value.startswith("Bearer ") or not value[7:]:
        fail("unauthenticated", "a bearer token is required", 401)
    actor = actor_for(state, value[7:])
    if not actor:
        fail("unauthenticated", "unknown bearer token", 401)
    return actor


def require(actor, capability):
    ok = can(actor, capability)
    if not ok:
        fail("forbidden", "caller is not allowed to make this call", 403)


def check_path_deployment(state, actor, did):
    ident(did, "deployment_id")
    if did not in state["deployments"]:
        fail("not_found", "deployment not found", 404)
    if actor.startswith("team:") and state["deployments"][did]["team_id"] != actor[5:]:
        fail("not_found", "deployment not found", 404)


def check_path_advisory(state, aid):
    ident(aid, "advisory_id")
    if aid not in state["advisories"]:
        fail("not_found", "advisory not found", 404)


def parse_exposure_query(state, actor, query):
    allowed = {"deployment_id", "limit", "after"}
    if any(k not in allowed for k in query):
        fail("validation_failed", "unknown query parameter")
    did = query.get("deployment_id", [None])[0]
    if did is not None:
        check_path_deployment(state, actor, did)
    raw_limit = query.get("limit", ["100"])[0]
    try:
        lim = int(raw_limit)
    except Exception:
        fail("validation_failed", "limit must be an integer")
    if lim < 1 or lim > 500:
        fail("validation_failed", "limit must be 1 to 500")
    after = query.get("after", [None])[0]
    if after is not None:
        bits = after.split("/")
        if len(bits) != 2 or not ID_RE.fullmatch(bits[0]) or not ID_RE.fullmatch(bits[1]):
            fail("validation_failed", "after must be deployment_id/advisory_id")
    return did, lim, after


def handle(handler, state, signing_keys):
    parsed = urlparse(handler.path)
    path, method = parsed.path, handler.command
    if method == "GET" and path == "/health":
        return 200, {"ok": True}
    if path.startswith("/_test/"):
        if path == "/_test/reset" and method == "POST":
            body = body_json(handler)
            teams, deps, taken = validate_reset(body)
            old_secret = state["secret"]
            new = init_state(old_secret)
            new["teams"] = {k: {"token": v} for k, v in teams.items()}
            new["deployments"] = deps
            new["tokens"] = {v: "team:" + k for k, v in teams.items()}
            new["tokens"].update({body["feed_token"]: "feed", body["scanner_token"]: "scanner", body["ops_token"]: "ops"})
            new["taken_tokens"] = sorted(taken)
            state.clear(); state.update(new)
            return 204, None
        if path == "/_test/export" and method == "GET":
            public_state = dict(state)
            public_state.pop("secret", None)
            private, public = signing_keys
            doc = {"format": 1, "origin": public, "state": public_state}
            doc["signature"] = sign_document(private, doc)
            return 200, doc
        if path == "/_test/import" and method == "POST":
            body = body_json(handler)
            exact(body, {"format", "origin", "state", "signature"})
            if body["format"] != 1 or not isinstance(body["origin"], dict) or not isinstance(body["state"], dict) or not isinstance(body["signature"], str):
                fail("validation_failed", "invalid export document")
            if "secret" in body["state"]:
                fail("validation_failed", "export integrity check failed")
            private, public = signing_keys
            if body["origin"] != public or not verify_document(private, body["origin"], {"format": 1, "origin": body["origin"], "state": body["state"]}, body["signature"]):
                fail("validation_failed", "export integrity check failed")
            imported = dict(body["state"])
            imported["secret"] = state["secret"]
            validate_import_state(imported)
            state.clear(); state.update(imported)
            return 204, None
        fail("not_found", "endpoint not found", 404)

    actor = auth(handler, state)
    # Resolve capability and path IDs before reading/validating bodies.
    if path == "/tokens" and method == "POST":
        require(actor, "ops")
    elif path == "/releases" and method == "POST":
        require(actor, "feed")
    elif path == "/advisories" and method == "POST":
        require(actor, "feed")
    elif path.startswith("/advisories/") and path.endswith("/exploited") and method == "POST":
        require(actor, "feed")
        check_path_advisory(state, path.split("/")[2])
    elif path == "/advisories" and method == "GET":
        require(actor, "ops")
    elif path.startswith("/advisories/") and method == "GET":
        require(actor, "ops")
        check_path_advisory(state, path.split("/")[2])
    elif path.startswith("/deployments/") and path.endswith("/scans") and method == "POST":
        require(actor, "scanner")
        check_path_deployment(state, "ops", path.split("/")[2])
    elif path.startswith("/deployments/") and path.endswith("/changes") and method == "POST":
        require(actor, "ops")
        check_path_deployment(state, "ops", path.split("/")[2])
    elif path.startswith("/deployments/") and method == "GET":
        require(actor, "read_deployment")
        check_path_deployment(state, actor, path.split("/")[2])
    elif path == "/exposures" and method == "GET":
        require(actor, "exposures")
    elif path == "/plans" and method == "POST":
        require(actor, "ops")
    elif path == "/summary" and method == "GET":
        require(actor, "ops")
    else:
        fail("not_found", "endpoint not found", 404)

    if path.startswith("/deployments/") and path.endswith("/scans"):
        body = body_json(handler)
        fields(body, ("day", "packages"))
        d = day(body["day"])
        if not isinstance(body["packages"], list): fail("validation_failed", "packages must be a list")
        packages = {}
        for x in body["packages"]:
            exact(x, {"package", "version"}); p = package(x["package"]); v = version_text(x["version"])
            if p in packages: fail("validation_failed", "package listed twice")
            packages[p] = v
        key = validate_key(handler.headers)
        did = path.split("/")[2]
        def op():
            for p, v in packages.items():
                if release_key(p, v) not in state["releases"]: fail("unknown_release", "scan references an unknown release", 409)
            dep = state["deployments"][did]; dep["packages"] = packages; dep["last_scan_day"] = d; dep["scans"].append({"day": d, "packages": packages})
            reconcile_deployment(state, did, d)
            return 200, {"deployment": deployment_view(state, did)}
        return idem_call(state, actor, key, path, body, d, op)

    if path.startswith("/deployments/") and path.endswith("/changes"):
        body = body_json(handler); fields(body, ("day",), ("criticality", "windows")); d = day(body["day"])
        if "criticality" not in body and "windows" not in body: fail("validation_failed", "change needs criticality or windows")
        if "criticality" in body and (not is_int(body["criticality"]) or not 1 <= body["criticality"] <= 5): fail("validation_failed", "criticality must be 1 to 5")
        if "windows" in body: windows(body["windows"])
        key = validate_key(handler.headers); did = path.split("/")[2]
        def op():
            state["seq"] += 1; c = {"day": d, "seq": state["seq"]}; c.update({k: body[k] for k in ("criticality", "windows") if k in body})
            state["deployments"][did]["changes"].append(c)
            if d >= state["high_day"]:
                if "criticality" in c: state["deployments"][did]["criticality"] = c["criticality"]
                if "windows" in c: state["deployments"][did]["windows"] = c["windows"]
            return 200, {"deployment": deployment_view(state, did)}
        return idem_call(state, actor, key, path, body, d, op)

    if path == "/releases" and method == "POST":
        body = body_json(handler); exact(body, {"package", "version", "day"}); p = package(body["package"]); v = version_text(body["version"]); d = day(body["day"]); key = validate_key(handler.headers)
        def op():
            if release_key(p, v) in state["releases"]: fail("already_released", "release already exists", 409)
            state["releases"][release_key(p, v)] = {"package": p, "version": v, "day": d}
            return 201, {"release": {"package": p, "version": v, "day": d}}
        return idem_call(state, actor, key, path, body, d, op)

    if path == "/advisories" and method == "POST":
        body = body_json(handler); exact(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"})
        aid = ident(body["advisory_id"], "advisory_id"); p = package(body["package"]); d = day(body["day"])
        if not isinstance(body["ranges"], list) or not 1 <= len(body["ranges"]) <= 10: fail("validation_failed", "ranges must contain 1 to 10 entries")
        rs = [range_obj(r) for r in body["ranges"]]
        if not is_int(body["severity"]) or not 0 <= body["severity"] <= 100: fail("validation_failed", "invalid severity")
        if not is_int(body["likelihood"]) or not 0 <= body["likelihood"] <= 1000: fail("validation_failed", "invalid likelihood")
        key = validate_key(handler.headers)
        def op():
            if aid in state["advisories"]: fail("already_exists", "advisory already exists", 409)
            a = {"advisory_id": aid, "package": p, "ranges": rs, "severity": body["severity"], "likelihood": body["likelihood"], "published_day": d, "exploited_day": None}
            state["advisories"][aid] = a; reconcile_advisory(state, aid, d)
            return 201, {"advisory": advisory_view(a)}
        return idem_call(state, actor, key, path, body, d, op)

    if path.startswith("/advisories/") and path.endswith("/exploited") and method == "POST":
        body = body_json(handler); exact(body, {"day"}); d = day(body["day"]); key = validate_key(handler.headers); aid = path.split("/")[2]
        def op():
            a = state["advisories"][aid]
            if a["exploited_day"] is not None: fail("already_exploited", "advisory is already exploited", 409)
            a["exploited_day"] = d
            return 200, {"advisory": advisory_view(a)}
        return idem_call(state, actor, key, path, body, d, op)

    if path == "/tokens" and method == "POST":
        body = body_json(handler); fields(body, ("token", "day"), ("role", "team_id")); d = day(body["day"]); tok = string(body["token"], "token")
        if "role" in body:
            role = string(body["role"], "role")
            if role not in ("feed", "scanner", "team"): fail("validation_failed", "invalid role")
            if role == "team":
                if "team_id" not in body: fail("validation_failed", "team_id is required")
                team_id = ident(body["team_id"], "team_id"); target = "team:" + team_id
            else:
                if "team_id" in body: fail("validation_failed", "team_id is not allowed")
                target = role
        else:
            if set(body) != {"token", "day", "team_id"}: fail("validation_failed", "team_id is required")
            team_id = ident(body["team_id"], "team_id"); target = "team:" + team_id
        key = validate_key(handler.headers)
        def op():
            if tok in state["taken_tokens"]: fail("token_taken", "token has already been held", 409)
            if target.startswith("team:") and target[5:] not in state["teams"]: fail("not_found", "team not found", 404)
            state["taken_tokens"].append(tok); state["tokens"] = {t: a for t, a in state["tokens"].items() if a != target}; state["tokens"][tok] = target
            if target.startswith("team:"): state["teams"][target[5:]]["token"] = tok
            return 200, {"token": {"team_id": target[5:] if target.startswith("team:") else target, "day": d}}
        return idem_call(state, actor, key, path, body, d, op)

    if path.startswith("/deployments/") and method == "GET":
        return 200, {"deployment": deployment_view(state, path.split("/")[2])}

    if path == "/advisories" and method == "GET":
        return 200, {"advisories": [advisory_view(state["advisories"][k]) for k in sorted(state["advisories"])]}
    if path.startswith("/advisories/") and method == "GET":
        return 200, {"advisory": advisory_view(state["advisories"][path.split("/")[2]])}

    if path == "/exposures" and method == "GET":
        query = parse_qs(parsed.query, keep_blank_values=True); did, lim, after = parse_exposure_query(state, actor, query)
        rows = [e for e in state["exposures"] if e["closed_day"] is None and (did is None or e["deployment_id"] == did) and (not actor.startswith("team:") or state["deployments"][e["deployment_id"]]["team_id"] == actor[5:])]
        rows.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
        if after:
            rows = [e for e in rows if (e["deployment_id"], e["advisory_id"]) > tuple(after.split("/"))]
        page = rows[:lim]
        return 200, {"exposures": [exposed(state, e) for e in page], "has_more": len(rows) > lim}

    if path == "/plans" and method == "POST":
        body = body_json(handler); exact(body, {"day", "slots"}); d = day(body["day"])
        if not is_int(body["slots"]) or not 0 <= body["slots"] <= 1000: fail("validation_failed", "slots must be 0 to 1000")
        key = validate_key(handler.headers)
        def op():
            if str(d) in state["plans"]: fail("already_planned", "a plan already exists for this day", 409)
            candidates = []
            for e in state["exposures"]:
                if e["closed_day"] is not None: continue
                dep = state["deployments"][e["deployment_id"]]; meta = current_meta(dep, d)
                if d % 7 not in meta["windows"]: continue
                current = dep["packages"].get(e["package"])
                if current is None: continue
                newer = []
                for rel in state["releases"].values():
                    if rel["package"] == e["package"] and version(rel["version"]) > version(current) and not advisory_matches(state["advisories"][e["advisory_id"]], rel["version"]):
                        newer.append(rel["version"])
                if newer:
                    candidates.append(( -weight(state, e, d), e["deployment_id"], e["advisory_id"], min(newer, key=version)))
            candidates.sort()
            upgrades = []; used = set()
            for _, did, aid, ver in candidates:
                pkg = state["advisories"][aid]["package"]
                if (did, pkg) in used or len(upgrades) >= body["slots"]: continue
                upgrades.append({"deployment_id": did, "package": pkg, "version": ver}); used.add((did, pkg))
            plan = {"day": d, "slots": body["slots"], "upgrades": upgrades}; state["plans"][str(d)] = plan
            return 201, {"plan": plan}
        return idem_call(state, actor, key, path, body, d, op)

    if path == "/summary" and method == "GET":
        open_rows = [e for e in state["exposures"] if e["closed_day"] is None]
        return 200, {"day": state["high_day"], "open_exposures": len(open_rows), "overdue": sum(state["high_day"] > e["fix_by"] for e in open_rows), "exploited_open": sum(state["advisories"][e["advisory_id"]]["exploited_day"] is not None for e in open_rows), "risk": sum(weight(state, e, state["high_day"]) for e in open_rows)}
    fail("not_found", "endpoint not found", 404)


def validate_import_state(s):
    required = {"format", "secret", "high_day", "teams", "deployments", "tokens", "taken_tokens", "releases", "advisories", "exposures", "plans", "idem", "seq"}
    if set(s) != required or s["format"] != 1 or not isinstance(s["high_day"], int) or s["high_day"] < 0:
        fail("validation_failed", "invalid exported state")
    if not isinstance(s["teams"], dict) or not isinstance(s["deployments"], dict) or not isinstance(s["tokens"], dict):
        fail("validation_failed", "invalid exported state")
    if any(not isinstance(k, str) or not isinstance(v, dict) for k, v in s["deployments"].items()): fail("validation_failed", "invalid deployments")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self): self.run()
    def do_POST(self): self.run()
    def log_message(self, fmt, *args): return
    def run(self):
        conn = sqlite3.connect(DB_PATH, timeout=30)
        try:
            with LOCK:
                conn.execute("BEGIN IMMEDIATE")
                state = load_state(conn)
                signing_keys = load_signing_keys(conn)
                try:
                    status, payload = handle(self, state, signing_keys)
                except Bad as e:
                    status, payload = e.status, error_body(e.code, e.message)
                except Exception:
                    status, payload = 500, error_body("internal_error", "internal server error")
                save_state(conn, state)
                conn.commit()
        except Exception:
            conn.rollback(); status, payload = 500, error_body("internal_error", "internal server error")
        finally:
            conn.close()
        raw = b"" if payload is None else json_bytes(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        if raw: self.wfile.write(raw)


if __name__ == "__main__":
    setup_db()
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
