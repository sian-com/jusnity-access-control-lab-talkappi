#!/usr/bin/env bash
# solution（4層の修正版）を実機で検証する。各層を独立に確かめ、1項目でも期待と違えば非ゼロで止まる。
# 検証の前に api と gateway を再起動して、前回の実行で残ったメモリ上の遮断状態を消す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18860}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_form_desk -v ON_ERROR_STOP=1 -t -A -c "$1"
}

wait_ready() {
  local ok=0 resp
  for _ in $(seq 1 30); do
    resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
    if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-form-desk-lab" and d.get("submissions_seeded")==6 else 1)' 2>/dev/null; then
      ok=1
      break
    fi
    sleep 1
  done
  if [[ "$ok" -ne 1 ]]; then
    echo "ERROR: jusnity-form-desk-lab did not become ready on ${BASE_URL} (another service on this port?)" >&2
    exit 1
  fi
}

echo "=== [0] Readiness, container check, and reset of in-memory block state ==="
for svc in db api gateway; do
  if [[ -z "$(docker compose ps -q "$svc")" ]]; then
    echo "ERROR: service '${svc}' of this compose project is not running (run: docker compose up -d --build)" >&2
    exit 1
  fi
done
wait_ready
docker compose restart api >/dev/null
docker compose restart gateway >/dev/null
wait_ready

start_audit="$(psql_q 'SELECT coalesce(max(log_id), 0) FROM access_audit_logs;')"
start_alert="$(psql_q 'SELECT coalesce(max(alert_id), 0) FROM security_alerts;')"
if ! [[ "$start_audit" =~ ^[0-9]+$ && "$start_alert" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read audit/alert positions (audit=${start_audit} alert=${start_alert})" >&2
  exit 1
fi
echo "audit log_id > ${start_audit}, alert_id > ${start_alert} are this run's records"

echo "=== [1] Layer 1: result page is shown only to the holder of that submission's receipt key ==="
python3 - "$BASE_URL" "$TMP_DIR/new_submission.json" <<'PY'
import json, sys, urllib.error, urllib.request

base, out_path = sys.argv[1], sys.argv[2]

def req(path, data=None):
    r = urllib.request.Request(base + path, data=data, method="POST" if data is not None else "GET")
    if data is not None:
        r.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8", "replace")

def fail(msg):
    sys.exit(f"FAIL: {msg}")

PII_1002 = ("佐藤 花子", "090-0000-0012", "hanako.sato@example.invalid", "東京都サンプル区2-2-2", "結婚記念日")
PII_1003 = ("鈴木 一郎", "090-0000-0013", "ichiro.suzuki@example.invalid", "東京都サンプル区3-3-3")

# 正常系1：正しいキーで自分の申込結果を開ける（キャッシュ・リファラーにキーを残さない見出し付き）
st, h, body = req("/result/1002?key=labkey-1002-bravo")
if st != 200 or any(m not in body for m in PII_1002):
    fail(f"/result/1002 with its own key should show the entry (status={st})")
if h.get("cache-control") != "no-store" or h.get("referrer-policy") != "no-referrer":
    fail(f"/result/1002 missing Cache-Control: no-store / Referrer-Policy: no-referrer: {h}")

# 正常系2：新しく申し込み、応答の result_url で自分の結果を開ける
payload = {"applicant_name": "山本 さくら", "phone": "090-0000-0099", "email": "sakura.yamamoto@example.invalid",
           "address": "東京都サンプル区9-9-9", "answers": {"人数": "1"}}
st, h, body = req("/api/forms/DEMO-DINNER/submissions", json.dumps(payload).encode())
if st != 201:
    fail(f"new submission returned {st}: {body}")
created = json.loads(body)
if set(created) != {"submission_id", "result_url", "edit_data_url"} or not isinstance(created["submission_id"], int) or created["submission_id"] < 1007:
    fail(f"unexpected submission response {created}")
new_key = created["result_url"].split("key=", 1)[1]
if len(new_key) < 30 or created["edit_data_url"] != f"/api/submissions/{created['submission_id']}/edit-data?key={new_key}":
    fail(f"issued receipt key/urls look wrong: {created}")
st, h, body = req(created["result_url"])
if st != 200 or "山本 さくら" not in body or "090-0000-0099" not in body:
    fail(f"result_url of the new submission did not show it (status={st})")

# 異常系：キーなし・空・他人のキー・存在しない番号は、区別できない同じ 404 で拒否
cases = [
    "/result/1002",
    "/result/1002?key=",
    "/result/1002?key=labkey-1003-charlie",
    "/result/9999?key=labkey-1002-bravo",
]
for path in cases:
    st, h, body = req(path)
    if st != 404:
        fail(f"{path} expected 404, got {st}")
    if json.loads(body) != {"detail": "not_found"}:
        fail(f"{path} unexpected deny body {body!r}")
    if h.get("cache-control") != "no-store":
        fail(f"{path} deny response lacks Cache-Control: no-store")
    for m in PII_1002 + PII_1003:
        if m in body:
            fail(f"{path} leaked '{m}'")

json.dump({"submission_id": created["submission_id"], "key": new_key, "edit_data_url": created["edit_data_url"]},
          open(out_path, "w", encoding="utf-8"))
print("PASS [1]: own key -> 200 (no-store, no-referrer); new submission's result_url -> 200; "
      "no key / empty / other's key / unknown number -> identical 404 without personal data.")
PY

echo "=== [2] Layer 2: the related edit-data API applies the same key check ==="
python3 - "$BASE_URL" "$TMP_DIR/new_submission.json" <<'PY'
import json, sys, urllib.error, urllib.request

base, new_path = sys.argv[1], sys.argv[2]
new = json.load(open(new_path, encoding="utf-8"))

def req(path):
    try:
        with urllib.request.urlopen(base + path, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8", "replace")

def fail(msg):
    sys.exit(f"FAIL: {msg}")

st, h, body = req("/api/submissions/1002/edit-data?key=labkey-1002-bravo")
if st != 200 or h.get("cache-control") != "no-store":
    fail(f"edit-data 1002 with its own key: status={st} headers={h}")
d = json.loads(body)
want = {"submission_id": 1002, "form_code": "DEMO-DINNER", "applicant_name": "佐藤 花子", "phone": "090-0000-0012",
        "email": "hanako.sato@example.invalid", "address": "東京都サンプル区2-2-2",
        "answers": {"人数": "3", "記念日": "結婚記念日"}, "status": "received"}
if d != want:
    fail(f"edit-data 1002 body mismatch: {d}")

st, h, body = req(new["edit_data_url"])
if st != 200 or json.loads(body).get("applicant_name") != "山本 さくら":
    fail(f"edit_data_url of the new submission failed (status={st})")

cases = [
    "/api/submissions/1002/edit-data",
    "/api/submissions/1002/edit-data?key=",
    "/api/submissions/1002/edit-data?key=labkey-1003-charlie",
    "/api/submissions/9999/edit-data?key=labkey-1002-bravo",
]
for path in cases:
    st, h, body = req(path)
    if st != 404 or json.loads(body) != {"detail": "not_found"}:
        fail(f"{path} expected identical 404, got {st} {body!r}")
    for m in ("佐藤 花子", "090-0000-0012", "hanako.sato@example.invalid", "結婚記念日", "鈴木 一郎"):
        if m in body:
            fail(f"{path} leaked '{m}'")
print("PASS [2]: edit-data returns the entry only with its own key (seeded and newly issued); 4 deny cases -> identical 404.")
PY

echo "=== [3] Layer 3: every allow/deny above is recorded 1-to-1, without personal data or receipt keys ==="
psql_q "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT * FROM access_audit_logs WHERE log_id > ${start_audit}) t;" > "$TMP_DIR/audit_l12.json"
docker compose logs --no-color api gateway > "$TMP_DIR/container_logs.txt" 2>&1
python3 - "$TMP_DIR/audit_l12.json" "$TMP_DIR/new_submission.json" "$TMP_DIR/container_logs.txt" <<'PY'
import json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
new = json.load(open(sys.argv[2], encoding="utf-8"))
logs = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8", errors="replace")
rows = json.loads(raw)
n = f"submission:{new['submission_id']}"

def fail(msg):
    sys.exit(f"FAIL: {msg}")

expected = [
    ("result_page", "submission:1002", "allowed", "key_verified"),
    ("submission_create", n, "allowed", "created"),
    ("result_page", n, "allowed", "key_verified"),
    ("result_page", "submission:1002", "denied", "missing_key"),
    ("result_page", "submission:1002", "denied", "missing_key"),
    ("result_page", "submission:1002", "denied", "key_mismatch"),
    ("result_page", "submission:9999", "denied", "unknown_submission"),
    ("edit_data", "submission:1002", "allowed", "key_verified"),
    ("edit_data", n, "allowed", "key_verified"),
    ("edit_data", "submission:1002", "denied", "missing_key"),
    ("edit_data", "submission:1002", "denied", "missing_key"),
    ("edit_data", "submission:1002", "denied", "key_mismatch"),
    ("edit_data", "submission:9999", "denied", "unknown_submission"),
]
actual = [(r["endpoint_kind"], r["target_ref"], r["decision"], r["reason"]) for r in rows]
if actual != expected:
    fail(f"audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
clients = {r["client_ref"] for r in rows}
if len(clients) != 1 or "" in clients or "unknown" in clients:
    fail(f"host requests should share one gateway-provided client_ref, got {clients}")

secrets_and_pii = [
    "山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 次郎", "田中 美咲", "伊藤 健太", "山本 さくら",
    "090-0000-00", "@example.invalid", "サンプル区", "結婚記念日", "えび", "labkey-", new["key"],
]
for s in secrets_and_pii:
    if s in raw:
        fail(f"access_audit_logs contains '{s}'")
for s in ("labkey-", new["key"], "key="):
    if s in logs:
        fail(f"api/gateway container logs contain '{s}' (receipt key left in access logs)")
print(f"PASS [3]: {len(rows)} requests matched {len(rows)} audit rows in order (allowed/denied with reasons); "
      "no personal data or keys in audit rows or in api/gateway logs.")
PY

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL: app DB role is superuser")
    for label, sql in [
        ("audit_delete", "DELETE FROM access_audit_logs"),
        ("audit_update", "UPDATE access_audit_logs SET decision = 'allowed'"),
        ("audit_select", "SELECT * FROM access_audit_logs LIMIT 1"),
        ("alert_delete", "DELETE FROM security_alerts"),
    ]:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded for the app role")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print("PASS [3]: app role cannot read, update or delete the audit/alert records (SQLSTATE 42501).")
PY

echo "=== [4] Layer 4: a burst of failures from one client is blocked with 429; other clients keep working ==="
docker compose exec -T api python3 - <<'PY'
import json, sys, urllib.error, urllib.request

def get(path):
    try:
        with urllib.request.urlopen(f"http://gateway:8080{path}", timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8", "replace")

statuses = []
for i in range(40):
    path = f"/result/1003?key=burst-wrong-{i}" if i % 2 == 0 else f"/api/submissions/1003/edit-data?key=burst-wrong-{i}"
    st, h, body = get(path)
    statuses.append(st)
    if "鈴木 一郎" in body or "090-0000-0013" in body:
        sys.exit(f"FAIL: burst request {i} leaked personal data")
    if st == 429:
        if json.loads(body) != {"detail": "too_many_failed_attempts"}:
            sys.exit(f"FAIL: unexpected 429 body {body!r}")
        ra = h.get("retry-after", "")
        if not ra.isdigit() or int(ra) <= 0:
            sys.exit(f"FAIL: 429 without a positive Retry-After header: {h}")
if statuses[:10] != [404] * 10 or statuses[10:] != [429] * 30:
    sys.exit(f"FAIL: expected 10x404 then 30x429, got {statuses}")
st, _, body = get("/result/1003?key=labkey-1003-charlie")
if st != 429 or "鈴木 一郎" in body:
    sys.exit(f"FAIL: blocked client should stay blocked even with the right key, got {st}")
print("PASS [4]: burst client got 10x404 then 30x429 (Retry-After), and stays blocked even with a valid key.")
PY

gw_body="$(docker compose exec -T gateway wget -q -O - 'http://127.0.0.1:8080/result/1004?key=labkey-1004-delta')" || {
  echo "FAIL: another client (gateway-local) could not open its own result after the burst" >&2
  exit 1
}
if [[ "$gw_body" != *"高橋 次郎"* ]]; then
  echo "FAIL: another client's own result page did not show its entry" >&2
  exit 1
fi
host_code="$(curl -sS -m 5 -o "$TMP_DIR/host_after.html" -w '%{http_code}' "${BASE_URL}/result/1002?key=labkey-1002-bravo" || true)"
if [[ "$host_code" != "200" ]] || ! grep -q '佐藤 花子' "$TMP_DIR/host_after.html"; then
  echo "FAIL: host client was affected by another client's block (status=${host_code})" >&2
  exit 1
fi

psql_q "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT * FROM access_audit_logs WHERE log_id > ${start_audit}) t;" > "$TMP_DIR/audit_all.json"
psql_q "SELECT coalesce(json_agg(t ORDER BY t.alert_id)::text, '[]') FROM (SELECT * FROM security_alerts WHERE alert_id > ${start_alert}) t;" > "$TMP_DIR/alerts.json"
python3 - "$TMP_DIR/audit_all.json" "$TMP_DIR/alerts.json" <<'PY'
import json, pathlib, sys

rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
alerts = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))

def fail(msg):
    sys.exit(f"FAIL: {msg}")

host = rows[0]["client_ref"]
tail = rows[13:]
if len(tail) != 43:
    fail(f"expected 43 audit rows after layer 1/2 (41 burst + 1 gateway-local + 1 host), got {len(tail)}")
burst, gw, host_after = tail[:41], tail[41], tail[42:]
burst_client = burst[0]["client_ref"]
if burst_client in (host, "127.0.0.1") or any(r["client_ref"] != burst_client for r in burst):
    fail(f"burst rows should all come from one separate client: {[r['client_ref'] for r in burst]}")
got = [(r["decision"], r["reason"]) for r in burst]
want = [("denied", "key_mismatch")] * 10 + [("blocked", "client_blocked")] * 31
if got != want:
    fail(f"burst audit rows mismatch: {got}")
if (gw["client_ref"], gw["endpoint_kind"], gw["target_ref"], gw["decision"]) != ("127.0.0.1", "result_page", "submission:1004", "allowed"):
    fail(f"gateway-local client row mismatch: {gw}")
if len(host_after) != 1 or (host_after[0]["client_ref"], host_after[0]["decision"]) != (host, "allowed"):
    fail(f"host row after the burst mismatch: {host_after}")
if len(alerts) != 1:
    fail(f"expected exactly 1 new security alert, got {alerts}")
a = alerts[0]
if (a["client_ref"], a["alert_kind"], a["failure_count"]) != (burst_client, "access_control_failure_burst", 10):
    fail(f"security alert mismatch: {a}")
print(f"PASS [4]: 1 alert (access_control_failure_burst, 10 failures) for the burst client only; "
      f"gateway-local and host clients were served normally.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
