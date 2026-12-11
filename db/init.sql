-- 教材用の架空データのみ。実在の施設・人物・連絡先とは関係ありません。

CREATE TABLE lab_facilities (
    facility_id   INTEGER PRIMARY KEY,
    facility_code TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL
);

CREATE TABLE lab_forms (
    form_code   TEXT PRIMARY KEY,
    facility_id INTEGER NOT NULL REFERENCES lab_facilities(facility_id),
    title       TEXT NOT NULL
);

-- 申込（フォームに入力された内容）。申込番号は連番。
-- view_key_sha256：申込直後に申込者へ渡す受付キー（URL の key）の SHA-256。平文は保存しない。
CREATE TABLE lab_submissions (
    submission_id   SERIAL PRIMARY KEY,
    form_code       TEXT NOT NULL REFERENCES lab_forms(form_code),
    applicant_name  TEXT NOT NULL,
    phone           TEXT NOT NULL,
    email           TEXT NOT NULL,
    address         TEXT NOT NULL,
    answers         JSONB NOT NULL DEFAULT '{}'::jsonb,
    view_key_sha256 CHAR(64) NOT NULL,
    status          TEXT NOT NULL DEFAULT 'received',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- アクセス記録（許可・拒否・遮断）。氏名などの入力内容と受付キーは入れない。
-- client_ref（接続元の IP アドレス）は個人に関わる情報になり得るため、実運用では保持期限を決めて古い行を削除する。
CREATE TABLE access_audit_logs (
    log_id        BIGSERIAL PRIMARY KEY,
    occurred_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    client_ref    TEXT NOT NULL,
    endpoint_kind TEXT NOT NULL,
    target_ref    TEXT NOT NULL,
    decision      TEXT NOT NULL,
    reason        TEXT NOT NULL DEFAULT ''
);

-- 監視の通知（同じ接続元からの拒否の急増など）
CREATE TABLE security_alerts (
    alert_id      BIGSERIAL PRIMARY KEY,
    raised_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    client_ref    TEXT NOT NULL,
    alert_kind    TEXT NOT NULL,
    failure_count INTEGER NOT NULL
);

INSERT INTO lab_facilities (facility_id, facility_code, display_name) VALUES
    (1, 'demo_hotel_a', 'デモホテル サンプル本館'),
    (2, 'demo_golf_b', 'デモゴルフ倶楽部 サンプルコース');

INSERT INTO lab_forms (form_code, facility_id, title) VALUES
    ('DEMO-DINNER', 1, '夕食の予約'),
    ('DEMO-SHUTTLE', 1, '送迎の申込'),
    ('DEMO-COMPE', 2, '大会参加の申込');

INSERT INTO lab_submissions (submission_id, form_code, applicant_name, phone, email, address, answers, view_key_sha256) VALUES
    (1001, 'DEMO-DINNER',  '山田 太郎', '090-0000-0011', 'taro.yamada@example.invalid',    '東京都サンプル区1-1-1', '{"人数": "2", "アレルギー": "えび"}',               encode(sha256('labkey-1001-alpha'::bytea), 'hex')),
    (1002, 'DEMO-DINNER',  '佐藤 花子', '090-0000-0012', 'hanako.sato@example.invalid',    '東京都サンプル区2-2-2', '{"人数": "3", "記念日": "結婚記念日"}',             encode(sha256('labkey-1002-bravo'::bytea), 'hex')),
    (1003, 'DEMO-SHUTTLE', '鈴木 一郎', '090-0000-0013', 'ichiro.suzuki@example.invalid',  '東京都サンプル区3-3-3', '{"到着": "サンプル空港 10:30着"}',                  encode(sha256('labkey-1003-charlie'::bytea), 'hex')),
    (1004, 'DEMO-COMPE',   '高橋 次郎', '090-0000-0014', 'jiro.takahashi@example.invalid', '東京都サンプル区4-4-4', '{"ハンディキャップ": "18"}',                       encode(sha256('labkey-1004-delta'::bytea), 'hex')),
    (1005, 'DEMO-COMPE',   '田中 美咲', '090-0000-0015', 'misaki.tanaka@example.invalid',  '東京都サンプル区5-5-5', '{"同伴者": "2名"}',                                encode(sha256('labkey-1005-echo'::bytea), 'hex')),
    (1006, 'DEMO-SHUTTLE', '伊藤 健太', '090-0000-0016', 'kenta.ito@example.invalid',      '東京都サンプル区6-6-6', '{"到着": "サンプル駅 15:00着"}',                    encode(sha256('labkey-1006-foxtrot'::bytea), 'hex'));

SELECT setval('lab_submissions_submission_id_seq', 1006, true);

-- アプリ接続ロール（スーパーユーザーではない）。申込の表は必要な列だけ、記録・通知の表は内容の列の追記のみ。
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app;
GRANT SELECT ON lab_facilities, lab_forms TO lab_app;
-- 申込番号・状態・作成日時はアプリから指定させない（既定値と連番に任せる）
GRANT INSERT (form_code, applicant_name, phone, email, address, answers, view_key_sha256) ON lab_submissions TO lab_app;
GRANT SELECT (submission_id, form_code, applicant_name, phone, email, address, answers, view_key_sha256, status) ON lab_submissions TO lab_app;
-- 記録と通知の表は、内容の列だけ追加できる。番号（log_id・alert_id）と時刻（occurred_at・raised_at）は
-- 連番と DB の既定値（now()）に任せ、アプリから指定させない（時刻を偽った記録を書けないように）
GRANT INSERT (client_ref, endpoint_kind, target_ref, decision, reason) ON access_audit_logs TO lab_app;
GRANT INSERT (client_ref, alert_kind, failure_count) ON security_alerts TO lab_app;
GRANT USAGE ON SEQUENCE lab_submissions_submission_id_seq, access_audit_logs_log_id_seq, security_alerts_alert_id_seq TO lab_app;
