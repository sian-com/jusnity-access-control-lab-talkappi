"""教材用の申込フォーム受付サービス（架空データ・ローカル専用）。solution：4層の修正版。"""
import hashlib
import hmac
import html
import os
import secrets
import socket
import threading
import time
from collections import deque
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

DATABASE_URL = os.environ["DATABASE_URL"]
app = FastAPI(title="Lab Form Desk", docs_url=None, redoc_url=None, openapi_url=None)

# 層4：同じ接続元からの拒否が FAILURE_WINDOW_SEC 秒に FAILURE_THRESHOLD 回に達したら BLOCK_SEC 秒止める
FAILURE_THRESHOLD = 10
FAILURE_WINDOW_SEC = 60
BLOCK_SEC = 300
# 遮断中の要求は、接続元ごとに BLOCKED_LOG_INTERVAL_SEC 秒に1件だけ記録する（遮断された相手が記録を際限なく増やせないように）
BLOCKED_LOG_INTERVAL_SEC = 60
MAX_KEY_LEN = 128
_DUMMY_DIGEST = "0" * 64

# X-Real-IP を信用するのは、この名前のコンテナ（入口の Nginx）から来た要求だけ。
# 名前を引いた結果は短く覚え、覚えていない送り元から来たら（gateway の作り直しで IP が変わった場合など）すぐ引き直す
TRUSTED_PROXY_HOST = os.environ.get("TRUSTED_PROXY_HOST", "gateway")
_PROXY_CACHE_SEC = 5
_PROXY_RECHECK_MIN_SEC = 1
# 遮断の管理表を掃除する間隔（入った接続元を消さずに増え続けないように）
_PRUNE_INTERVAL_SEC = 60

NOT_FOUND = "not_found"
BLOCKED = "too_many_failed_attempts"
NO_STORE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


class SubmissionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    applicant_name: str = Field(min_length=1, max_length=50)
    phone: str = Field(min_length=1, max_length=20)
    email: str = Field(min_length=3, max_length=120)
    address: str = Field(min_length=1, max_length=200)
    answers: dict[str, str] = Field(default_factory=dict, max_length=10)


class FailureLimiter:
    """接続元ごとの拒否の回数を数え、急増した接続元を一定時間止める（1プロセス内のメモリで保持）。"""

    def __init__(self, threshold: int, window_sec: int, block_sec: int):
        self.threshold = threshold
        self.window_sec = window_sec
        self.block_sec = block_sec
        self._lock = threading.Lock()
        self._failures: dict[str, deque] = {}
        self._blocked_until: dict[str, float] = {}
        self._blocked_logged_at: dict[str, float] = {}
        self._pruned_at = time.monotonic()

    def _prune_locked(self, now: float) -> None:
        """期限の過ぎた項目を消す（_lock を持った状態で呼ぶ）。窓の外の拒否・終わった遮断・古い記録の時刻を捨てる。"""
        if now - self._pruned_at < _PRUNE_INTERVAL_SEC:
            return
        self._pruned_at = now
        for client in list(self._failures):
            q = self._failures[client]
            while q and q[0] <= now - self.window_sec:
                q.popleft()
            if not q:
                del self._failures[client]
        for client, until in list(self._blocked_until.items()):
            if until <= now:
                del self._blocked_until[client]
        for client, last in list(self._blocked_logged_at.items()):
            if now - last >= BLOCKED_LOG_INTERVAL_SEC and client not in self._blocked_until:
                del self._blocked_logged_at[client]

    def blocked_for(self, client: str) -> int:
        now = time.monotonic()
        with self._lock:
            until = self._blocked_until.get(client, 0.0)
            if until <= now:
                self._blocked_until.pop(client, None)
                return 0
            return max(1, int(until - now))

    def should_record_blocked(self, client: str) -> bool:
        """遮断中の要求を記録するか。接続元ごとに一定時間に1件だけ True を返す。"""
        now = time.monotonic()
        with self._lock:
            last = self._blocked_logged_at.get(client)
            if last is not None and now - last < BLOCKED_LOG_INTERVAL_SEC:
                return False
            self._blocked_logged_at[client] = now
            return True

    def register_failure(self, client: str) -> Optional[int]:
        """拒否を1回数える。この1回で遮断に入ったときだけ、窓の中の拒否回数を返す。"""
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            q = self._failures.setdefault(client, deque())
            q.append(now)
            while q and q[0] <= now - self.window_sec:
                q.popleft()
            if len(q) >= self.threshold and self._blocked_until.get(client, 0.0) <= now:
                count = len(q)
                self._blocked_until[client] = now + self.block_sec
                self._blocked_logged_at.pop(client, None)
                q.clear()
                return count
            return None


limiter = FailureLimiter(FAILURE_THRESHOLD, FAILURE_WINDOW_SEC, BLOCK_SEC)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def key_digest(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


_proxy_ips: set[str] = set()
_proxy_resolved_at = float("-inf")
_proxy_lock = threading.Lock()


def _resolve_proxy_locked(now: float) -> None:
    global _proxy_ips, _proxy_resolved_at
    try:
        _proxy_ips = {ai[4][0] for ai in socket.getaddrinfo(TRUSTED_PROXY_HOST, None)}
    except OSError:
        _proxy_ips = set()
    _proxy_resolved_at = now


def is_trusted_proxy(peer: str) -> bool:
    """送り元が入口の Nginx（TRUSTED_PROXY_HOST）か。

    - 名前を引いた結果は _PROXY_CACHE_SEC 秒だけ使う（gateway が作り直されて古い IP が別のコンテナに渡っても、信用が長く残らない）。
    - 覚えている IP と違う送り元から来たら、_PROXY_RECHECK_MIN_SEC 秒に1回まで、その場で引き直す（新しい gateway をすぐ信用する）。
    - 名前を引けないときは、だれの X-Real-IP も信用しない。このとき gateway 経由の要求はすべて gateway の IP で判定されるため、
      1つの接続元の拒否で全員がまとめて止まる側に倒れる（見出しの偽装を受け入れるより安全側。README 参照）。
    """
    now = time.monotonic()
    with _proxy_lock:
        if now - _proxy_resolved_at >= _PROXY_CACHE_SEC:
            _resolve_proxy_locked(now)
        elif peer not in _proxy_ips and now - _proxy_resolved_at >= _PROXY_RECHECK_MIN_SEC:
            _resolve_proxy_locked(now)
        return peer in _proxy_ips


def client_ref(request: Request) -> str:
    """接続元。X-Real-IP は入口の Nginx から来た要求のときだけ採用する。

    Nginx は利用者が送った X-Real-IP を接続元の値で上書きする。Nginx を通さず api に直接届いた要求
    （同じ内部ネットワークのコンテナなど）は、見出しを偽っても TCP の接続元で判定する。
    uvicorn は --no-proxy-headers で起動し、request.client を実際の接続元のままにしている。
    """
    peer = request.client.host if request.client else "unknown"
    real_ip = (request.headers.get("x-real-ip") or "").strip()
    if real_ip and len(real_ip) <= 64 and is_trusted_proxy(peer):
        return real_ip
    return peer


def record_audit(conn, client: str, endpoint_kind: str, target_ref: str, decision: str, reason: str,
                 commit: bool = True) -> None:
    """層3：許可・拒否・遮断を記録する。氏名などの入力内容と受付キーは入れない。失敗したら要求ごと失敗させる。

    commit=False のときは呼び出し側のトランザクションに含め、ほかの書き込みと一緒に確定させる。
    """
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO access_audit_logs (client_ref, endpoint_kind, target_ref, decision, reason) "
            "VALUES (%s, %s, %s, %s, %s)",
            (client[:64], endpoint_kind, target_ref[:64], decision, reason),
        )
    if commit:
        conn.commit()


def blocked_wait(conn, client: str, endpoint_kind: str, target: str) -> int:
    """層4：遮断中なら残り秒数を返す（0 なら遮断していない）。遮断中の要求の記録は一定時間に1件だけ。"""
    wait = limiter.blocked_for(client)
    if wait and limiter.should_record_blocked(client):
        record_audit(conn, client, endpoint_kind, target, "blocked", "client_blocked")
    return wait


def reject_if_blocked(conn, client: str, endpoint_kind: str, target: str) -> None:
    """層4：遮断中の接続元は、キーが正しくても 429 で止める。"""
    wait = blocked_wait(conn, client, endpoint_kind, target)
    if wait:
        raise HTTPException(status_code=429, detail=BLOCKED, headers={"Retry-After": str(wait), **NO_STORE})


def raise_alert(conn, client: str, failure_count: int) -> None:
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO security_alerts (client_ref, alert_kind, failure_count) VALUES (%s, %s, %s)",
            (client[:64], "access_control_failure_burst", failure_count),
        )
    conn.commit()


def record_denial(conn, client: str, endpoint_kind: str, target: str, reason: str) -> None:
    """層3・層4：拒否を理由つきで記録し、遮断の回数に数える（しきい値に達したら通知を残す）。"""
    record_audit(conn, client, endpoint_kind, target, "denied", reason)
    burst = limiter.register_failure(client)
    if burst is not None:
        raise_alert(conn, client, burst)


def fetch_submission(conn, submission_id: int) -> Optional[dict]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT s.submission_id, s.form_code, f.title AS form_title, s.applicant_name, s.phone,
                   s.email, s.address, s.answers, s.view_key_sha256, s.status
            FROM lab_submissions s JOIN lab_forms f ON f.form_code = s.form_code
            WHERE s.submission_id = %s
            """,
            (submission_id,),
        )
        return cur.fetchone()


def authorize_submission_view(conn, request: Request, endpoint_kind: str, submission_id: int, key: Optional[str]) -> dict:
    """層1・層2で共通に使う確認。申込の受付キーを持つ正当な利用者にだけ申込内容を渡す。

    - 層4：遮断中の接続元は、キーが正しくても 429 で止める。
    - 層1/2：key なし・空・長すぎ・誤り・他の申込のキー・存在しない番号は、区別できない同じ 404 で拒否する。
    - 層3：判断ごとに理由を記録する（応答は同じでも、記録には理由を分けて残す）。
    """
    client = client_ref(request)
    target = f"submission:{submission_id}"

    reject_if_blocked(conn, client, endpoint_kind, target)

    row = fetch_submission(conn, submission_id)
    expected = row["view_key_sha256"] if row else _DUMMY_DIGEST
    if not key:
        reason = "missing_key"
    elif len(key) > MAX_KEY_LEN:
        reason = "key_too_long"
    else:
        matched = hmac.compare_digest(key_digest(key), expected)
        reason = None if (row is not None and matched) else ("unknown_submission" if row is None else "key_mismatch")

    if reason is not None:
        record_denial(conn, client, endpoint_kind, target, reason)
        raise HTTPException(status_code=404, detail=NOT_FOUND, headers=NO_STORE)

    record_audit(conn, client, endpoint_kind, target, "allowed", "key_verified")
    return row


# 入力の検証エラー（数値でない申込番号・不正な申込の本文など）も、対象の3つの機能では拒否として記録し、遮断の回数に数える
_ENDPOINT_KINDS = {
    "/result/{submission_id}": "result_page",
    "/api/submissions/{submission_id}/edit-data": "edit_data",
    "/api/forms/{form_code}/submissions": "submission_create",
}


@app.exception_handler(RequestValidationError)
def validation_failed(request: Request, exc: RequestValidationError):
    """FastAPI の既定の 422 は入力値をそのまま返すため、理由だけの短い本文にそろえる。"""
    route = request.scope.get("route")
    endpoint_kind = _ENDPOINT_KINDS.get(getattr(route, "path", ""))
    if endpoint_kind is None:
        return JSONResponse(status_code=422, content={"detail": "invalid_request"}, headers=NO_STORE)
    client = client_ref(request)
    if endpoint_kind == "submission_create":
        target = f"form:{str(request.path_params.get('form_code', ''))[:40]}"
    else:
        # 数値でない申込番号は、入力をそのまま記録に入れない
        target = "submission:invalid"
    with get_conn() as conn:
        wait = blocked_wait(conn, client, endpoint_kind, target)
        if wait:
            return JSONResponse(status_code=429, content={"detail": BLOCKED},
                                headers={"Retry-After": str(wait), **NO_STORE})
        record_denial(conn, client, endpoint_kind, target, "invalid_request")
    return JSONResponse(status_code=422, content={"detail": "invalid_request"}, headers=NO_STORE)


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_submissions WHERE submission_id <= 1006")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-form-desk-lab", "variant": "hardened-solution", "submissions_seeded": cnt}


@app.get("/", response_class=HTMLResponse)
def index():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT f.form_code, f.title, fa.display_name FROM lab_forms f "
            "JOIN lab_facilities fa ON fa.facility_id = f.facility_id ORDER BY f.form_code"
        )
        forms = cur.fetchall()
    items = "".join(
        f"<li>{html.escape(f['display_name'])}：{html.escape(f['title'])}（<code>{html.escape(f['form_code'])}</code>）</li>"
        for f in forms
    )
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>Lab Form Desk</title></head>"
        f"<body><h1>申込フォーム（教材用）</h1><ul>{items}</ul>"
        "<p>申込は <code>POST /api/forms/{form_code}/submissions</code> へ JSON で送ります。</p></body></html>"
    )


@app.post("/api/forms/{form_code}/submissions", status_code=201)
def create_submission(form_code: str, body: SubmissionIn, request: Request):
    view_key = secrets.token_urlsafe(24)
    client = client_ref(request)
    with get_conn() as conn:
        # 層4：遮断中の接続元は申込も受け付けない
        target = f"form:{form_code[:40]}"
        reject_if_blocked(conn, client, "submission_create", target)
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM lab_forms WHERE form_code = %s", (form_code,))
            found = cur.fetchone() is not None
        if not found:
            # 存在しないフォームへの申込も拒否として記録し、遮断の回数に数える（フォームコードの総当たりを止める）
            record_denial(conn, client, "submission_create", target, "form_not_found")
            raise HTTPException(status_code=404, detail="form_not_found", headers=NO_STORE)
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO lab_submissions (form_code, applicant_name, phone, email, address, answers, view_key_sha256)
                VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING submission_id
                """,
                (form_code, body.applicant_name, body.phone, body.email, body.address, Jsonb(body.answers), key_digest(view_key)),
            )
            sid = cur.fetchone()["submission_id"]
        # 申込の保存と記録を1つのトランザクションで確定する（記録に失敗したら申込も残さない）
        record_audit(conn, client, "submission_create", f"submission:{sid}", "allowed", "created", commit=False)
        conn.commit()
    return JSONResponse(
        status_code=201,
        content={
            "submission_id": sid,
            "result_url": f"/result/{sid}?key={view_key}",
            "edit_data_url": f"/api/submissions/{sid}/edit-data?key={view_key}",
        },
        headers={"Cache-Control": "no-store"},
    )


@app.get("/result/{submission_id}", response_class=HTMLResponse)
def result_page(submission_id: int, request: Request, key: Optional[str] = None):
    """層1：申込結果の画面。受付キーを持つ申込者だけに表示する。"""
    with get_conn() as conn:
        row = authorize_submission_view(conn, request, "result_page", submission_id, key)

    answers = "".join(
        f"<li>{html.escape(str(k))}：{html.escape(str(v))}</li>" for k, v in (row["answers"] or {}).items()
    )
    page = (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>申込結果</title></head><body>"
        f"<h1>申込を受け付けました（{html.escape(row['form_title'])}）</h1>"
        f"<dl id='submission' data-submission-id='{row['submission_id']}'>"
        f"<dt>申込番号</dt><dd>{row['submission_id']}</dd>"
        f"<dt>氏名</dt><dd>{html.escape(row['applicant_name'])}</dd>"
        f"<dt>電話番号</dt><dd>{html.escape(row['phone'])}</dd>"
        f"<dt>メールアドレス</dt><dd>{html.escape(row['email'])}</dd>"
        f"<dt>住所</dt><dd>{html.escape(row['address'])}</dd>"
        f"</dl><h2>ご回答</h2><ul>{answers}</ul></body></html>"
    )
    return HTMLResponse(page, headers=NO_STORE)


@app.get("/api/submissions/{submission_id}/edit-data")
def edit_data(submission_id: int, request: Request, key: Optional[str] = None):
    """層2：変更フォームの初期値。結果画面と同じ確認を通す（画面の遷移元を前提にしない）。"""
    with get_conn() as conn:
        row = authorize_submission_view(conn, request, "edit_data", submission_id, key)
    return JSONResponse(
        {
            "submission_id": row["submission_id"],
            "form_code": row["form_code"],
            "applicant_name": row["applicant_name"],
            "phone": row["phone"],
            "email": row["email"],
            "address": row["address"],
            "answers": row["answers"] or {},
            "status": row["status"],
        },
        headers=NO_STORE,
    )
