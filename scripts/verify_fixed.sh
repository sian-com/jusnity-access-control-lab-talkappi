#!/usr/bin/env bash
# solution（4層の修正版）を実機で検証する。各層を独立に確かめ、1項目でも期待と違えば非ゼロで止まる。
# 検証の前に api と gateway を再起動して、前回の実行で残ったメモリ上の遮断状態を消す。
# ホストからの拒否は [1] で8回・[2] で4回（遮断のしきい値は10回）。間で再起動して数え直すので、
# どちらにも2回以上の余裕がある（拒否の確認を足すときは、この余裕の中に収めるか、再起動を足すこと）。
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
    if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-form-desk-lab" and d.get("variant")=="hardened-solution" and d.get("submissions_seeded")==6 else 1)' 2>/dev/null; then
      ok=1
      break
    fi
    sleep 1
  done
  if [[ "$ok" -ne 1 ]]; then
    echo "ERROR: jusnity-form-desk-lab (variant=hardened-solution, 6 seeded submissions) did not become ready on ${BASE_URL} (another service or the vulnerable main on this port?)" >&2
    exit 1
  fi
}

# api のメモリ上の遮断状態を消す（api の IP が変わっても届くよう、gateway も再起動して名前を引き直させる）
reset_block_state() {
  docker compose restart api >/dev/null
  docker compose restart gateway >/dev/null
  wait_ready
}

echo "=== [0] Readiness, container check, and reset of in-memory block state ==="
for svc in db api gateway; do
  if [[ -z "$(docker compose ps -q "$svc")" ]]; then
    echo "ERROR: service '${svc}' of this compose project is not running (run: docker compose up -d --build)" >&2
    exit 1
  fi
done
wait_ready
reset_block_state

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

# 異常系：キーなし・空・他人のキー・存在しない番号・長すぎるキーは、区別できない同じ 404 で拒否
cases = [
    "/result/1002",
    "/result/1002?key=",
    "/result/1002?key=labkey-1003-charlie",
    "/result/9999?key=labkey-1002-bravo",
    "/result/1002?key=" + "x" * 200,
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

# 異常系（入力の誤り）：数値でない番号・存在しないフォーム・不正な申込の本文も拒否する。
# 既定の 422 のように入力値を返さず、理由だけの短い本文にする（記録と遮断の回数への算入は [3]・[4] で確かめる）
st, h, body = req("/result/not-a-number")
if st != 422 or json.loads(body) != {"detail": "invalid_request"}:
    fail(f"/result/not-a-number expected 422 invalid_request, got {st} {body!r}")
st, h, body = req("/api/forms/NO-SUCH-FORM/submissions", json.dumps(payload).encode())
if st != 404 or json.loads(body) != {"detail": "form_not_found"}:
    fail(f"submission to an unknown form expected 404 form_not_found, got {st} {body!r}")
bad = {"applicant_name": "入力値 返却確認", "phone": "090-0000-0097", "unexpected": "x"}
st, h, body = req("/api/forms/DEMO-DINNER/submissions", json.dumps(bad).encode())
if st != 422 or json.loads(body) != {"detail": "invalid_request"} or "返却確認" in body:
    fail(f"invalid submission body expected 422 invalid_request without echoing the input, got {st} {body!r}")

json.dump({"submission_id": created["submission_id"], "key": new_key, "edit_data_url": created["edit_data_url"]},
          open(out_path, "w", encoding="utf-8"))
print("PASS [1]: own key -> 200 (no-store, no-referrer); new submission's result_url -> 200; "
      "no key / empty / other's key / unknown number / over-long key -> identical 404 without personal data; "
      "non-numeric number / unknown form / invalid body -> 422/404 without echoing the input.")
PY

# ホストの拒否回数（ここまで8回）を数え直す
reset_block_state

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
# Nginx のエラーログ（error 以下）は要求行をクエリごと書く。大きすぎる本文で error の行を起こし、目印のキーが残らないことを見る
errlog_marker="errlog-probe-$(date +%s)-${RANDOM}"
head -c 2000000 /dev/zero > "$TMP_DIR/big.bin"
errlog_code="$(curl -sS -m 10 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/octet-stream' \
  --data-binary @"$TMP_DIR/big.bin" "${BASE_URL}/result/1002?key=${errlog_marker}" || true)"
if [[ "$errlog_code" != "413" ]]; then
  echo "FAIL: oversized-body probe expected 413 from the gateway, got ${errlog_code}" >&2
  exit 1
fi
sleep 1
new_key="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["key"])' "$TMP_DIR/new_submission.json")"
# ログをファイルに書き出す直し方でも見逃さないよう、コンテナ内のログの置き場所も受付キーで検索する。
# 公式イメージの /var/log/nginx/*.log は /dev/stdout・/dev/stderr へのリンクで、grep -r がたどると読み終わらない。
# そのため find -type f で通常のファイルだけを選んで検索する（リンク・パイプ・ソケットは対象外）
file_hits=""
for spec in "gateway:/var/log/nginx /var/cache/nginx /tmp /run" "api:/app /tmp"; do
  svc="${spec%%:*}"; dirs="${spec#*:}"
  out="$(docker compose exec -T "$svc" sh -c 'm1="$1"; m2="$2"; m3="$3"; shift 3; find "$@" -type f -exec grep -lsF -e "$m1" -e "$m2" -e "$m3" {} + 2>/dev/null; echo EXEC_OK' _ \
    "$new_key" "labkey-" "$errlog_marker" $dirs)" || true
  if [[ "$out" != *EXEC_OK* ]]; then
    echo "FAIL: could not search files in the ${svc} container" >&2
    exit 1
  fi
  file_hits+="${out//EXEC_OK/}"
done
if [[ -n "${file_hits//[[:space:]]/}" ]]; then
  echo "FAIL: receipt keys found in files inside the containers: ${file_hits}" >&2
  exit 1
fi
psql_q "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT * FROM access_audit_logs WHERE log_id > ${start_audit}) t;" > "$TMP_DIR/audit_l12.json"
docker compose logs --no-color api gateway > "$TMP_DIR/container_logs.txt" 2>&1
python3 - "$TMP_DIR/audit_l12.json" "$TMP_DIR/new_submission.json" "$TMP_DIR/container_logs.txt" "$errlog_marker" <<'PY'
import json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
new = json.load(open(sys.argv[2], encoding="utf-8"))
logs = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8", errors="replace")
errlog_marker = sys.argv[4]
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
    ("result_page", "submission:1002", "denied", "key_too_long"),
    ("result_page", "submission:invalid", "denied", "invalid_request"),
    ("submission_create", "form:NO-SUCH-FORM", "denied", "form_not_found"),
    ("submission_create", "form:DEMO-DINNER", "denied", "invalid_request"),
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
    "090-0000-00", "@example.invalid", "サンプル区", "結婚記念日", "えび", "labkey-", new["key"], "返却確認",
]
for s in secrets_and_pii:
    if s in raw:
        fail(f"access_audit_logs contains '{s}'")
# 正の対照：ゲートウェイのアクセスログは取れている（クエリなしの形で 413 の行がある）
if '"POST /result/1002" 413' not in logs or '"GET /result/1002" 200' not in logs:
    fail("gateway access log lines (without query) were not found in container logs; cannot judge leaks")
for s in ("labkey-", new["key"], "key=", errlog_marker):
    if s in logs:
        fail(f"api/gateway container logs contain '{s}' (receipt key left in access/error logs)")
for s in secrets_and_pii:
    if s in logs:
        fail(f"api/gateway container logs contain personal data '{s}'")
print(f"PASS [3]: {len(rows)} requests matched {len(rows)} audit rows in sequence (allowed/denied with reasons); "
      "no personal data or keys in audit rows, api/gateway logs (incl. an error-level 413 line) or log files.")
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
        ("audit_insert_time", "INSERT INTO access_audit_logs (occurred_at, client_ref, endpoint_kind, target_ref, decision, reason) "
                              "VALUES (now() - interval '1 day', 'x', 'x', 'x', 'x', 'x')"),
        ("audit_insert_id", "INSERT INTO access_audit_logs (log_id, client_ref, endpoint_kind, target_ref, decision, reason) "
                            "VALUES (900000, 'x', 'x', 'x', 'x', 'x')"),
        ("alert_delete", "DELETE FROM security_alerts"),
        ("alert_update", "UPDATE security_alerts SET failure_count = 0"),
        ("alert_select", "SELECT * FROM security_alerts LIMIT 1"),
        ("alert_insert_time", "INSERT INTO security_alerts (raised_at, client_ref, alert_kind, failure_count) "
                              "VALUES (now() - interval '1 day', 'x', 'x', 1)"),
        ("alert_insert_id", "INSERT INTO security_alerts (alert_id, client_ref, alert_kind, failure_count) VALUES (900000, 'x', 'x', 1)"),
        ("submission_update", "UPDATE lab_submissions SET status = 'cancelled'"),
        ("submission_delete", "DELETE FROM lab_submissions"),
        ("submission_insert_id", "INSERT INTO lab_submissions (submission_id, form_code, applicant_name, phone, email, address, "
                                 "answers, view_key_sha256) VALUES (5000, 'DEMO-DINNER', 'x', 'x', 'x', 'x', '{}', 'x')"),
        ("submission_select_created_at", "SELECT created_at FROM lab_submissions LIMIT 1"),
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
print("PASS [3]: app role cannot read, update or delete the audit/alert records, nor set their ids/timestamps, "
      "and cannot update/delete submissions or touch submission_id/created_at (SQLSTATE 42501).")
PY

echo "=== [4] Layer 4: a burst of failures from one client is blocked with 429; other clients keep working ==="
burst_start="$(psql_q 'SELECT coalesce(max(log_id), 0) FROM access_audit_logs;')"
docker compose exec -T api python3 - <<'PY'
import json, sys, urllib.error, urllib.request

def get(path):
    try:
        with urllib.request.urlopen(f"http://gateway:8080{path}", timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8", "replace")

def post(path, data):
    req = urllib.request.Request(f"http://gateway:8080{path}", data=json.dumps(data).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8", "replace")

probe_payload = {"applicant_name": "総当たり 確認", "phone": "090-0000-0096", "email": "probe@example.invalid",
                 "address": "東京都サンプル区7-7-7", "answers": {}}
# 結果画面・edit-data の誤りキーと、存在しないフォームへの申込（フォームコードの総当たり）を混ぜて40回
statuses = []
for i in range(40):
    if i % 3 == 0:
        st, h, body = get(f"/result/1003?key=burst-wrong-{i}")
    elif i % 3 == 1:
        st, h, body = get(f"/api/submissions/1003/edit-data?key=burst-wrong-{i}")
    else:
        st, h, body = post(f"/api/forms/NO-SUCH-FORM-{i}/submissions", probe_payload)
    statuses.append(st)
    if "鈴木 一郎" in body or "090-0000-0013" in body:
        sys.exit(f"FAIL: burst request {i} leaked personal data")
    if st == 404 and json.loads(body) != ({"detail": "form_not_found"} if i % 3 == 2 else {"detail": "not_found"}):
        sys.exit(f"FAIL: unexpected 404 body for burst request {i}: {body!r}")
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
payload = json.dumps({"applicant_name": "遮断 確認", "phone": "090-0000-0098", "email": "blocked@example.invalid",
                      "address": "東京都サンプル区8-8-8", "answers": {}}).encode()
req = urllib.request.Request("http://gateway:8080/api/forms/DEMO-DINNER/submissions", data=payload, method="POST",
                             headers={"Content-Type": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        st = r.status
except urllib.error.HTTPError as e:
    st = e.code
if st != 429:
    sys.exit(f"FAIL: blocked client could still create a submission (status={st})")
st, _, body = get("/result/not-a-number")
if st != 429:
    sys.exit(f"FAIL: blocked client got {st} for an invalid request (expected 429 before input validation)")
print("PASS [4]: burst client (wrong keys mixed with unknown-form submissions) got 10x404 then 30x429 (Retry-After), "
      "and stays blocked even with a valid key, a new submission or an invalid request.")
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

n_subs_after="$(psql_q "SELECT count(*) FROM lab_submissions WHERE applicant_name = '遮断 確認';")"
if [[ "$n_subs_after" != "0" ]]; then
  echo "FAIL: a submission from the blocked client was stored (count=${n_subs_after})" >&2
  exit 1
fi
api_ips="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$(docker compose ps -q api)")"
psql_q "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT * FROM access_audit_logs WHERE log_id > ${start_audit}) t;" > "$TMP_DIR/audit_all.json"
psql_q "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT * FROM access_audit_logs WHERE log_id > ${burst_start}) t;" > "$TMP_DIR/audit_burst.json"
psql_q "SELECT coalesce(json_agg(t ORDER BY t.alert_id)::text, '[]') FROM (SELECT * FROM security_alerts WHERE alert_id > ${start_alert}) t;" > "$TMP_DIR/alerts.json"
python3 - "$TMP_DIR/audit_all.json" "$TMP_DIR/audit_burst.json" "$TMP_DIR/alerts.json" "$api_ips" <<'PY'
import json, pathlib, sys

rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
tail = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
alerts = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
api_ips = set(sys.argv[4].split())

def fail(msg):
    sys.exit(f"FAIL: {msg}")

host = rows[0]["client_ref"]
# 遮断中の要求（429 が30回＋正しいキー＋申込＋入力の誤り）は、遮断ごとに最初の1件だけ記録される
if len(tail) != 13:
    fail(f"expected 13 audit rows in layer 4 (10 denied + 1 blocked + 1 gateway-local + 1 host), got {len(tail)}: "
         f"{[(r['client_ref'], r['decision'], r['reason']) for r in tail]}")
burst, gw, host_after = tail[:11], tail[11], tail[12:]
burst_client = burst[0]["client_ref"]
if burst_client in (host, "127.0.0.1") or any(r["client_ref"] != burst_client for r in burst):
    fail(f"burst rows should all come from one separate client: {[r['client_ref'] for r in burst]}")
if burst_client not in api_ips:
    fail(f"burst client_ref {burst_client!r} is not the api container's address {api_ips} (X-Real-IP from the gateway not used)")
got = [(r["endpoint_kind"], r["target_ref"], r["decision"], r["reason"]) for r in burst]
want = []
for i in range(10):
    if i % 3 == 0:
        want.append(("result_page", "submission:1003", "denied", "key_mismatch"))
    elif i % 3 == 1:
        want.append(("edit_data", "submission:1003", "denied", "key_mismatch"))
    else:
        want.append(("submission_create", f"form:NO-SUCH-FORM-{i}", "denied", "form_not_found"))
want.append(("edit_data", "submission:1003", "blocked", "client_blocked"))  # 11回目（i=10）が遮断の最初の1件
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
print(f"PASS [4]: unknown-form submissions counted toward the block like wrong keys; 1 alert (access_control_failure_burst, "
      f"10 failures) for the burst client only; blocked requests were recorded once (not 33 times); "
      f"gateway-local and host clients were served normally.")
PY

echo "=== [5] Supporting hardening: X-Real-IP is trusted only from the gateway; api/db are on internal networks only; gateway cannot reach db ==="
spoof_start="$(psql_q 'SELECT coalesce(max(log_id), 0) FROM access_audit_logs;')"
# (a) ホストから X-Real-IP を偽って送っても、ゲートウェイが上書きする
spoof_code="$(curl -sS -m 5 -o /dev/null -w '%{http_code}' -H 'X-Real-IP: 203.0.113.77' "${BASE_URL}/result/1001?key=labkey-1001-alpha" || true)"
if [[ "$spoof_code" != "200" ]]; then
  echo "FAIL: host request with a spoofed X-Real-IP and a valid key returned ${spoof_code}" >&2
  exit 1
fi
# (b) 同じ内部ネットワークの別のコンテナから、ゲートウェイを通さず api に直接、X-Real-IP を偽って送る
direct_out="$(docker compose run --rm --no-deps -T api python3 -c '
import http.client, json
c = http.client.HTTPConnection("api", 8000, timeout=5)
c.connect()
me = c.sock.getsockname()[0]
c.request("GET", "/result/1001?key=labkey-1001-alpha", headers={"X-Real-IP": "203.0.113.78"})
st = c.getresponse().status
print(json.dumps({"status": st, "self_ip": me}))
')" || {
  echo "FAIL: direct request from a one-off container on the internal network failed to run" >&2
  exit 1
}
psql_q "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT * FROM access_audit_logs WHERE log_id > ${spoof_start}) t;" > "$TMP_DIR/audit_spoof.json"
printf '%s\n' "$direct_out" | tail -n 1 > "$TMP_DIR/direct.json"
python3 - "$TMP_DIR/audit_spoof.json" "$TMP_DIR/audit_all.json" "$TMP_DIR/direct.json" <<'PY'
import json, pathlib, sys

rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
host = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))[0]["client_ref"]
direct = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))

def fail(msg):
    sys.exit(f"FAIL: {msg}")

if direct.get("status") != 200:
    fail(f"direct request to api with a valid key returned {direct}")
got = [(r["client_ref"], r["endpoint_kind"], r["target_ref"], r["decision"]) for r in rows]
want = [(host, "result_page", "submission:1001", "allowed"), (direct["self_ip"], "result_page", "submission:1001", "allowed")]
if got != want:
    fail(f"spoofed X-Real-IP was not ignored as expected\nexpected: {want}\nactual:   {got}")
print(f"PASS [5]: spoofed X-Real-IP from the host was overwritten by the gateway ({host}); a direct request to api from "
      f"another container was recorded with its real address ({direct['self_ip']}), not 203.0.113.78.")
PY

net_report=""
for svc in db api gateway; do
  cid="$(docker compose ps -q "$svc")"
  nets="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid")"
  hard="$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapDrop}}|{{json .HostConfig.SecurityOpt}}' "$cid")"
  internal=""
  for n in $nets; do
    internal+="$n=$(docker network inspect -f '{{.Internal}}' "$n") "
  done
  net_report+="${svc}|${internal}|${hard}"$'\n'
done
printf '%s' "$net_report" > "$TMP_DIR/net_report.txt"
python3 - "$TMP_DIR/net_report.txt" <<'PY'
import pathlib, sys

def fail(msg):
    sys.exit(f"FAIL: {msg}")

svc = {}
for line in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip().splitlines():
    name, nets, ro, capdrop, secopt = line.split("|")
    svc[name] = {"nets": dict(x.split("=") for x in nets.split()), "ro": ro, "capdrop": capdrop, "secopt": secopt}
if set(svc) != {"db", "api", "gateway"}:
    fail(f"could not inspect all containers: {sorted(svc)}")
for name in ("db", "api"):
    if not svc[name]["nets"] or any(v != "true" for v in svc[name]["nets"].values()):
        fail(f"{name} must be attached only to internal networks: {svc[name]['nets']}")
gw = svc["gateway"]["nets"].values()
if "false" not in gw or "true" not in gw:
    fail(f"gateway should be on one published (non-internal) and one internal network: {svc['gateway']['nets']}")
gw_nets, api_nets, db_nets = (set(svc[n]["nets"]) for n in ("gateway", "api", "db"))
if gw_nets & db_nets:
    fail(f"gateway and db must not share a network (gateway could reach db:5432 directly): {sorted(gw_nets & db_nets)}")
if not (api_nets & gw_nets) or not (api_nets & db_nets):
    fail(f"api should share one internal network with gateway and another with db: api={sorted(api_nets)}")
for name, v in svc.items():
    if v["ro"] != "true" or '"ALL"' not in v["capdrop"] or "no-new-privileges" not in v["secopt"]:
        fail(f"{name} is not hardened (read_only={v['ro']} cap_drop={v['capdrop']} security_opt={v['secopt']})")
print("PASS [5]: db/api are only on internal networks, gateway bridges published+internal (gateway-api), api bridges "
      "the two internal networks (gateway-api, api-db), gateway shares no network with db; all containers are read-only, "
      "cap_drop ALL, no-new-privileges.")
PY

# gateway から db へ実際に接続を試す（正の対照として、同じ方法で api:8000 には届くことを先に確かめる）
if ! docker compose exec -T gateway nc -z -w 3 api 8000 >/dev/null 2>&1; then
  echo "FAIL: control check failed: gateway could not reach api:8000 with nc (cannot judge the db reachability check)" >&2
  exit 1
fi
db_ips="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$(docker compose ps -q db)")"
for ip in $db_ips; do
  if docker compose exec -T gateway nc -z -w 3 "$ip" 5432 >/dev/null 2>&1; then
    echo "FAIL: gateway reached db at ${ip}:5432 (the gateway should have no path to the database)" >&2
    exit 1
  fi
done
echo "PASS [5]: gateway reaches api:8000 but not db:5432 (${db_ips% }) with nc."

docker compose exec -T api python3 - <<'PY'
import errno, socket, sys

for host, port in (("1.1.1.1", 443), ("9.9.9.9", 53)):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect((host, port))
        sys.exit(f"FAIL: api reached {host}:{port} (outbound traffic should have no route)")
    except OSError as e:
        if e.errno != errno.ENETUNREACH:
            sys.exit(f"FAIL: api -> {host}:{port} failed with {e!r}, expected ENETUNREACH (no route out of the internal network)")
    finally:
        s.close()
print("PASS [5]: api has no route to the outside (1.1.1.1:443 and 9.9.9.9:53 -> ENETUNREACH, no packet leaves).")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
