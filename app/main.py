"""教材用の申込フォーム受付サービス（架空データ・ローカル専用）。"""
import hashlib
import html
import os
import secrets
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

DATABASE_URL = os.environ["DATABASE_URL"]
app = FastAPI(title="Lab Form Desk", docs_url=None, redoc_url=None, openapi_url=None)


class SubmissionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    applicant_name: str = Field(min_length=1, max_length=50)
    phone: str = Field(min_length=1, max_length=20)
    email: str = Field(min_length=3, max_length=120)
    address: str = Field(min_length=1, max_length=200)
    answers: dict[str, str] = Field(default_factory=dict, max_length=10)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def key_digest(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def key_matches(row: dict, key: Optional[str]) -> bool:
    # 受付キーが付いていれば、その申込のキーと照合する。
    # キーの付かない閲覧（施設の画面や通知からの遷移）は従来どおり表示する。
    if key is None:
        return True
    return key_digest(key) == row["view_key_sha256"]


def fetch_submission(conn: psycopg.Connection, submission_id: int) -> Optional[dict]:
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


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_submissions WHERE submission_id <= 1006")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-form-desk-lab", "variant": "vulnerable-main", "submissions_seeded": cnt}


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
def create_submission(form_code: str, body: SubmissionIn):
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
    return {
        "submission_id": sid,
        "result_url": f"/result/{sid}?key={view_key}",
        "edit_data_url": f"/api/submissions/{sid}/edit-data?key={view_key}",
    }


@app.get("/result/{submission_id}", response_class=HTMLResponse)
def result_page(submission_id: int, key: Optional[str] = None):
    """申込結果の画面（申込直後に申込者が開く）。"""
    with get_conn() as conn:
        row = fetch_submission(conn, submission_id)
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    if not key_matches(row, key):
        raise HTTPException(status_code=403, detail="key_mismatch")

    answers = "".join(
        f"<li>{html.escape(str(k))}：{html.escape(str(v))}</li>" for k, v in (row["answers"] or {}).items()
    )
    return (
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


@app.get("/api/submissions/{submission_id}/edit-data")
def edit_data(submission_id: int, key: Optional[str] = None):
    """申込内容の変更フォームに入れる初期値（結果画面の「内容を変更する」から呼ばれる）。"""
    with get_conn() as conn:
        row = fetch_submission(conn, submission_id)
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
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
        }
    )
