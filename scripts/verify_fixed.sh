#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層を1つずつ確かめる。どの層の修正を戻しても、その層の検査で落ちる。
# 1件でも期待と違えば終了コード 1 で止まる。最後に ALL FIXED VERIFICATION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23380}"
DIRECT_PORT="${LAB_DIRECT_PORT:-23381}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-billing-cert-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

psql_db() {
  docker compose exec -T db psql -U postgres -d lab_billing -v ON_ERROR_STOP=1 -q -t -A -c "$1"
}

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-billing-cert-lab" and d.get("variant")=="hardened-solution" and d.get("certificates_seeded")==12 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

# 検査の前提をそろえる: 大量取得の抑止の窓（要求の記録）だけを空にする。取得記録は消さない
psql_db "DELETE FROM certificate_request_events;"
start_max_id="$(psql_db "SELECT coalesce(max(log_id), 0) FROM certificate_access_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read certificate_access_logs (got: ${start_max_id})" >&2
  exit 1
fi
# 実行のたびに変える目印（存在しない証明書番号）
RAND_ID="$(python3 -c 'import random; print(random.randint(60000, 69999))')"

cat > "$TMP_DIR/labhttp.py" <<'PY'
import json, os, sys, urllib.request, urllib.error

BASE = os.environ["BASE_URL"]
PII = ("山田 太郎", "佐藤 花子", "鈴木 一郎", "田中 美咲", "090-0000-00", "サンプル区", "example.invalid")

def get(path, auth=None):
    headers = {}
    if auth is not None:
        headers["Authorization"] = auth
    req = urllib.request.Request(BASE + path, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8", "replace")

def bearer(token):
    return "Bearer " + token

def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)

def expect_json(label, status, body, want_status, want_obj):
    if status != want_status:
        fail("%s: expected HTTP %s, got %s" % (label, want_status, status))
    try:
        obj = json.loads(body)
    except ValueError:
        fail("%s: body is not JSON: %r" % (label, body[:200]))
    if obj != want_obj:
        fail("%s: expected body %r, got %r" % (label, want_obj, obj))
    for p in PII:
        if p in body:
            fail("%s: personal data %r leaked in error body" % (label, p))
PY
export BASE_URL RAND_ID
export PYTHONPATH="$TMP_DIR"

echo "=== [1] Layer 1 (authorization): owner gets 200; other customers, unknown numbers, and bad sessions are refused ==="
python3 - <<'PY'
import json, os
from labhttp import get, bearer, fail, expect_json

rand_id = int(os.environ["RAND_ID"])
NOT_FOUND = {"detail": "certificate_not_found"}
UNAUTH = {"detail": "authentication_required"}

# 正常系: 自分の一覧と自分の証明書
st, h, body = get("/api/me/certificates", bearer("sess_demo_yamada"))
if st != 200 or [c["cert_id"] for c in json.loads(body)["certificates"]] != [10001, 10005, 10009]:
    fail("yamada certificate list: status=%s body=%r" % (st, body[:200]))
st, h, body = get("/api/certificates/10001/download", bearer("sess_demo_yamada"))
if st != 200:
    fail("owner download 10001 expected 200, got %s" % st)
for m in ("山田 太郎", "東京都サンプル区架空町1-1-1", "090-0000-0011", "データ利用量", "利用料金合計"):
    if m not in body:
        fail("owner certificate 10001 is missing %r" % m)
for other in ("佐藤 花子", "鈴木 一郎", "田中 美咲"):
    if other in body:
        fail("owner certificate 10001 contains another customer's name %r" % other)
if "attachment" not in h.get("content-disposition", "") or "no-store" not in h.get("cache-control", ""):
    fail("owner download headers: content-disposition=%r cache-control=%r" % (h.get("content-disposition"), h.get("cache-control")))

# 攻撃: 佐藤 花子のセッションで山田 太郎の証明書を、形を変えて取得しようとする
for label, path in (
    ("other-customer 10001", "/api/certificates/10001/download"),
    ("leading-zero 0010005", "/api/certificates/0010005/download"),
    ("extra query customer_id=1 on 10009", "/api/certificates/10009/download?customer_id=1"),
    ("unknown number %d" % rand_id, "/api/certificates/%d/download" % rand_id),
):
    st, h, body = get(path, bearer("sess_demo_sato"))
    expect_json(label, st, body, 404, NOT_FOUND)
    if "no-store" not in h.get("cache-control", ""):
        fail("%s: missing Cache-Control: no-store" % label)

# 未ログイン・不正・期限切れ・別方式のセッション
for label, auth in (
    ("no session", None),
    ("invalid session", bearer("sess_demo_invalid_xyz")),
    ("expired session", bearer("sess_demo_expired")),
    ("non-bearer scheme", "Basic sess_demo_sato"),
):
    st, h, body = get("/api/certificates/10001/download", auth)
    expect_json(label, st, body, 401, UNAUTH)

# 正常系: 佐藤 花子は自分の証明書を取得できる
st, h, body = get("/api/certificates/10002/download", bearer("sess_demo_sato"))
if st != 200 or "佐藤 花子" not in body or "山田 太郎" in body:
    fail("sato own certificate 10002: status=%s" % st)

st, h, body = get("/api/me/certificates")
expect_json("unauthenticated list", st, body, 401, UNAUTH)
for p in ("/openapi.json", "/docs"):
    st, h, body = get(p)
    if st != 404:
        fail("%s expected 404, got %s" % (p, st))
print("PASS [1]: owner 200 (with no-store/attachment); 4 forms of other/unknown numbers -> identical 404; 4 bad sessions -> 401.")
PY

echo "=== [2] Layer 2 (enumeration guard): the 6th distinct number within 10 minutes gets 429; other customers are not affected ==="
python3 - <<'PY'
import json
from labhttp import get, bearer, fail, expect_json

LIMITED = {"detail": "too_many_certificate_requests"}
# 鈴木 一郎のセッションで番号を順に変える（自分の証明書は 10003）
for i, cert_id in enumerate(range(10001, 10009), start=1):
    st, h, body = get("/api/certificates/%d/download" % cert_id, bearer("sess_demo_suzuki"))
    if i <= 5:
        if st == 429:
            fail("request #%d (cert %d) was limited too early" % (i, cert_id))
        if cert_id == 10003 and (st != 200 or "鈴木 一郎" not in body):
            fail("suzuki own certificate 10003 within the limit expected 200, got %s" % st)
    else:
        expect_json("request #%d (cert %d)" % (i, cert_id), st, body, 429, LIMITED)
        if not h.get("retry-after", "").isdigit():
            fail("429 response is missing a numeric Retry-After header")

# 上限を超えた顧客は自分の証明書も窓が明けるまで止まる
st, h, body = get("/api/certificates/10011/download", bearer("sess_demo_suzuki"))
expect_json("suzuki own 10011 after the limit", st, body, 429, LIMITED)

# ほかの顧客は止まらない
st, h, body = get("/api/certificates/10004/download", bearer("sess_demo_tanaka"))
if st != 200 or "田中 美咲" not in body:
    fail("tanaka own certificate 10004 expected 200 while suzuki is limited, got %s" % st)
print("PASS [2]: requests 1-5 not limited, 6-8 and the next one -> 429 with Retry-After; another customer still gets 200.")
PY

echo "=== [3] Layer 3 (configuration and DB privileges) ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: missing containers (api=${api_cid} db=${db_cid} gateway=${gw_cid})" >&2
  exit 1
fi

python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

api_cid, db_cid, gw_cid, port = sys.argv[1:5]

def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)

for name, cid in (("api", api_cid), ("db", db_cid)):
    ports = inspect(cid, "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in ports.values()):
        fail("%s publishes host ports: %s" % (name, ports))
    nets = inspect(cid, "{{json .NetworkSettings.Networks}}") or {}
    if not nets:
        fail("%s has no networks" % name)
    for net in nets:
        internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", net], text=True).strip()
        if internal != "true":
            fail("%s is attached to non-internal network %s" % (name, net))

gw_ports = inspect(gw_cid, "{{json .NetworkSettings.Ports}}") or {}
published = [(k, b) for k, v in gw_ports.items() for b in (v or [])]
if len(published) != 1 or published[0][0] != "8080/tcp" or published[0][1].get("HostIp") != "127.0.0.1" or published[0][1].get("HostPort") != port:
    fail("gateway must publish only 127.0.0.1:%s -> 8080/tcp, got %s" % (port, gw_ports))

cap_drop = inspect(api_cid, "{{json .HostConfig.CapDrop}}") or []
if "ALL" not in cap_drop:
    fail("api does not drop all capabilities: %s" % cap_drop)

for name, cid in (("api", api_cid), ("gateway", gw_cid)):
    sec_opt = inspect(cid, "{{json .HostConfig.SecurityOpt}}") or []
    if "no-new-privileges:true" not in sec_opt:
        fail("%s does not set no-new-privileges:true: %s" % (name, sec_opt))
PY

set +e
curl -sS -m 3 -o /dev/null "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null
direct_rc=$?
set -e
if [[ "$direct_rc" -ne 7 ]]; then
  echo "FAIL: expected connection refused (curl rc=7) on the old direct port ${DIRECT_PORT}, got rc=${direct_rc}" >&2
  exit 1
fi

pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 runs as root (uid=${pid1_uid})" >&2
  exit 1
fi

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)

denied = [
    ("secret table", "SELECT secret_value FROM portal_staff_secrets LIMIT 1"),
    ("unneeded column login_email", "SELECT login_email FROM lab_customers LIMIT 1"),
    ("all customer columns", "SELECT * FROM lab_customers LIMIT 1"),
    ("update certificate", "UPDATE payment_certificates SET total_fee_yen = 0 WHERE cert_id = 10001"),
    ("delete certificate", "DELETE FROM payment_certificates WHERE cert_id = 10001"),
    ("update customer", "UPDATE lab_customers SET phone_number = 'x' WHERE customer_id = 1"),
    ("insert session", "INSERT INTO lab_sessions (session_token, customer_id, expires_at) VALUES ('probe', 1, now())"),
    ("read access logs", "SELECT * FROM certificate_access_logs LIMIT 1"),
    ("tamper access logs (update)", "UPDATE certificate_access_logs SET decision = 'allowed'"),
    ("tamper access logs (delete)", "DELETE FROM certificate_access_logs"),
    ("clear request events", "DELETE FROM certificate_request_events"),
    ("create table", "CREATE TABLE lab_probe_tmp (x int)"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        fail("DB role is still superuser")
    # 正の対照: 証明書に要る列は読める
    if conn.execute("SELECT full_name FROM lab_customers WHERE customer_id = 1").fetchone()[0] != "山田 太郎":
        fail("app role cannot read the columns it needs")
    for label, sql in denied:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            fail("%s unexpectedly succeeded" % label)
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except psycopg.Error:
                pass
            if exc.sqlstate != "42501":
                fail("%s failed with sqlstate=%s (expected 42501)" % (label, exc.sqlstate))
print("PASS [3]: 12 unneeded DB operations denied with 42501; needed columns readable.")
PY
echo "PASS [3]: api/db have no host ports and only internal networks; gateway is 127.0.0.1:${PORT} only; direct port refused; api uid=${pid1_uid}, cap_drop ALL, no-new-privileges:true (api & gateway)."

echo "=== [4] Layer 4 (access records): every download attempt in this run is recorded 1-to-1 without personal data ==="
psql_db "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT log_id, actor_customer_id, cert_ref, decision, http_status, created_at FROM certificate_access_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" > "$TMP_DIR/new_logs.json"

python3 - "$TMP_DIR/new_logs.json" <<'PY'
import json, os, sys

raw = open(sys.argv[1], encoding="utf-8").read()
rows = json.loads(raw.strip() or "[]")
rand_id = os.environ["RAND_ID"]
D = "denied_not_found_or_not_owner"
U = "denied_unauthenticated"
R = "denied_rate_limited"
expected = [
    (1, "cert:10001", "allowed", 200),
    (2, "cert:10001", D, 404),
    (2, "cert:10005", D, 404),
    (2, "cert:10009", D, 404),
    (2, "cert:" + rand_id, D, 404),
    (None, "cert:10001", U, 401),
    (None, "cert:10001", U, 401),
    (None, "cert:10001", U, 401),
    (None, "cert:10001", U, 401),
    (2, "cert:10002", "allowed", 200),
    (3, "cert:10001", D, 404),
    (3, "cert:10002", D, 404),
    (3, "cert:10003", "allowed", 200),
    (3, "cert:10004", D, 404),
    (3, "cert:10005", D, 404),
    (3, "cert:10006", R, 429),
    (3, "cert:10007", R, 429),
    (3, "cert:10008", R, 429),
    (3, "cert:10011", R, 429),
    (4, "cert:10004", "allowed", 200),
]
actual = [(r["actor_customer_id"], r["cert_ref"], r["decision"], r["http_status"]) for r in rows]
if actual != expected:
    print("FAIL: access records mismatch\nexpected (%d): %s\nactual   (%d): %s" % (len(expected), expected, len(actual), actual), file=sys.stderr)
    sys.exit(1)
if any(not r.get("created_at") for r in rows):
    print("FAIL: access record without created_at", file=sys.stderr)
    sys.exit(1)
for secret in ("山田 太郎", "佐藤 花子", "鈴木 一郎", "田中 美咲", "090-0000-00", "サンプル区", "example.invalid", "sess_"):
    if secret in raw:
        print("FAIL: %r leaked into certificate_access_logs" % secret, file=sys.stderr)
        sys.exit(1)
print("PASS [4]: %d download attempts matched 1-to-1 (allowed/401/404/429) with no personal data or session tokens." % len(actual))
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
