"""教材用の申込フォーム受付サービス（架空データ・ローカル専用）。solution：4層の修正版。"""
import hashlib
import hmac
import html
import os
import secrets
import threading
import time
from collections import deque
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

DATABASE_URL = os.environ["DATABASE_URL"]
app = FastAPI(title="Lab Form Desk", docs_url=None, redoc_url=None, openapi_url=None)

# 層4：同じ接続元からの拒否が FAILURE_WINDOW_SEC 秒に FAILURE_THRESHOLD 回に達したら BLOCK_SEC 秒止める
FAILURE_THRESHOLD = 10
FAILURE_WINDOW_SEC = 60
BLOCK_SEC = 300
MAX_KEY_LEN = 128
_DUMMY_DIGEST = "0" * 64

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

    def blocked_for(self, client: str) -> int:
        now = time.monotonic()
        with self._lock:
            until = self._blocked_until.get(client, 0.0)
            if until <= now:
                self._blocked_until.pop(client, None)
                return 0
            return max(1, int(until - now))

    def register_failure(self, client: str) -> Optional[int]:
        """拒否を1回数える。この1回で遮断に入ったときだけ、窓の中の拒否回数を返す。"""
        now = time.monotonic()
        with self._lock:
            q = self._failures.setdefault(client, deque())
            q.append(now)
            while q and q[0] <= now - self.window_sec:
                q.popleft()
            if len(q) >= self.threshold and self._blocked_until.get(client, 0.0) <= now:
                count = len(q)
                self._blocked_until[client] = now + self.block_sec
                q.clear()
                return count
            return None


limiter = FailureLimiter(FAILURE_THRESHOLD, FAILURE_WINDOW_SEC, BLOCK_SEC)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def key_digest(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def client_ref(request: Request) -> str:
    # api はホストに公開せず、ゲートウェイだけが X-Real-IP を付け直して渡す（利用者の送った値は上書きされる）
    real_ip = (request.headers.get("x-real-ip") or "").strip()
    if real_ip and len(real_ip) <= 64:
        return real_ip
    return request.client.host if request.client else "unknown"


def record_audit(conn, client: str, endpoint_kind: str, target_ref: str, decision: str, reason: str) -> None:
    """層3：許可・拒否・遮断を記録する。氏名などの入力内容と受付キーは入れない。失敗したら要求ごと失敗させる。"""
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO access_audit_logs (client_ref, endpoint_kind, target_ref, decision, reason) "
            "VALUES (%s, %s, %s, %s, %s)",
            (client[:64], endpoint_kind, target_ref[:64], decision, reason),
        )
    conn.commit()


def raise_alert(conn, client: str, failure_count: int) -> None:
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO security_alerts (client_ref, alert_kind, failure_count) VALUES (%s, %s, %s)",
            (client[:64], "access_control_failure_burst", failure_count),
        )
    conn.commit()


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

    wait = limiter.blocked_for(client)
    if wait:
        record_audit(conn, client, endpoint_kind, target, "blocked", "client_blocked")
        raise HTTPException(status_code=429, detail=BLOCKED, headers={"Retry-After": str(wait), **NO_STORE})

    row = fetch_submission(conn, submission_id)
    expected = row["view_key_sha256"] if row else _DUMMY_DIGEST
    if not key or len(key) > MAX_KEY_LEN:
        reason = "missing_key"
    else:
        matched = hmac.compare_digest(key_digest(key), expected)
        reason = None if (row is not None and matched) else ("unknown_submission" if row is None else "key_mismatch")

    if reason is not None:
        record_audit(conn, client, endpoint_kind, target, "denied", reason)
        burst = limiter.register_failure(client)
        if burst is not None:
            raise_alert(conn, client, burst)
        raise HTTPException(status_code=404, detail=NOT_FOUND, headers=NO_STORE)

    record_audit(conn, client, endpoint_kind, target, "allowed", "key_verified")
    return row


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
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM lab_forms WHERE form_code = %s", (form_code,))
            if cur.fetchone() is None:
                raise HTTPException(status_code=404, detail="form_not_found")
            cur.execute(
                """
                INSERT INTO lab_submissions (form_code, applicant_name, phone, email, address, answers, view_key_sha256)
                VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING submission_id
                """,
                (form_code, body.applicant_name, body.phone, body.email, body.address, Jsonb(body.answers), key_digest(view_key)),
            )
            sid = cur.fetchone()["submission_id"]
        conn.commit()
        record_audit(conn, client_ref(request), "submission_create", f"submission:{sid}", "allowed", "created")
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
