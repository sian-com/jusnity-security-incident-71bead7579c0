-- 教材用の架空データのみ。実在の人物・企業・サービスとは関係ありません。

CREATE TABLE lab_customers (
    customer_id    INTEGER PRIMARY KEY,
    login_email    TEXT NOT NULL UNIQUE,
    full_name      TEXT NOT NULL,
    postal_address TEXT NOT NULL,
    phone_number   TEXT NOT NULL,
    plan_name      TEXT NOT NULL
);

CREATE TABLE lab_sessions (
    session_token TEXT PRIMARY KEY,
    customer_id   INTEGER NOT NULL REFERENCES lab_customers(customer_id),
    expires_at    TIMESTAMPTZ NOT NULL
);

-- 支払い証明書（会員ポータルからダウンロードする書類の元データ）
CREATE TABLE payment_certificates (
    cert_id        INTEGER PRIMARY KEY,
    customer_id    INTEGER NOT NULL REFERENCES lab_customers(customer_id),
    billing_month  TEXT NOT NULL,
    data_usage_gb  NUMERIC(6, 2) NOT NULL,
    total_fee_yen  INTEGER NOT NULL,
    line_items     JSONB NOT NULL,
    issued_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 証明書の取得記録（main ではアプリが何も書き込まない）
CREATE TABLE certificate_access_logs (
    log_id            BIGSERIAL PRIMARY KEY,
    actor_customer_id INTEGER,
    cert_ref          TEXT NOT NULL,
    decision          TEXT NOT NULL,
    http_status       INTEGER NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 層2: 大量取得の抑止に使う要求の記録（取得記録 certificate_access_logs とは別の表）
CREATE TABLE certificate_request_events (
    event_id     BIGSERIAL PRIMARY KEY,
    customer_id  INTEGER NOT NULL,
    cert_id      BIGINT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX certificate_request_events_window ON certificate_request_events (customer_id, requested_at);

-- アプリが参照する必要のない社内用の表（教材用のダミー値）
CREATE TABLE portal_staff_secrets (
    secret_id    SERIAL PRIMARY KEY,
    secret_name  TEXT NOT NULL,
    secret_value TEXT NOT NULL
);

INSERT INTO lab_customers (customer_id, login_email, full_name, postal_address, phone_number, plan_name) VALUES
    (1, 'taro.yamada@example.invalid',   '山田 太郎', '東京都サンプル区架空町1-1-1 サンプルハイツ101', '090-0000-0011', '教材用プランA'),
    (2, 'hanako.sato@example.invalid',   '佐藤 花子', '東京都サンプル区見本町2-2-2',                   '090-0000-0022', '教材用プランA'),
    (3, 'ichiro.suzuki@example.invalid', '鈴木 一郎', '東京都サンプル区試験町3-3-3',                   '090-0000-0033', '教材用プランB'),
    (4, 'misaki.tanaka@example.invalid', '田中 美咲', '東京都サンプル区演習町4-4-4',                   '090-0000-0044', '教材用プランB');

INSERT INTO lab_sessions (session_token, customer_id, expires_at) VALUES
    ('sess_demo_yamada',  1, now() + interval '365 days'),
    ('sess_demo_sato',    2, now() + interval '365 days'),
    ('sess_demo_suzuki',  3, now() + interval '365 days'),
    ('sess_demo_tanaka',  4, now() + interval '365 days'),
    ('sess_demo_expired', 1, now() - interval '1 day');

-- 証明書番号は 10001 から連番（3か月分 × 4人 = 12件）。cert_id = 10000 + 月番号 * 4 + 顧客ID
INSERT INTO payment_certificates (cert_id, customer_id, billing_month, data_usage_gb, total_fee_yen, line_items)
SELECT
    10000 + m * 4 + c,
    c,
    to_char(date '2026-03-01' + make_interval(months => m), 'YYYY-MM'),
    round((c * 3.5 + m * 1.25)::numeric, 2),
    1078 + c * 1000 + m * 110,
    jsonb_build_array(
        jsonb_build_object('item', '月額基本料（教材用）', 'yen', 980 + c * 1000 + m * 100),
        jsonb_build_object('item', 'オプション料（教材用）', 'yen', 0),
        jsonb_build_object('item', '消費税等（教材用）', 'yen', 98 + m * 10)
    )
FROM generate_series(0, 2) AS m, generate_series(1, 4) AS c;

INSERT INTO portal_staff_secrets (secret_name, secret_value) VALUES
    ('staff_console_note', 'demo_staff_note_not_real');

-- 層3: アプリの接続ロールを最小権限にする（スーパーユーザーにしない。列と操作の単位で許可する）
CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

REVOKE ALL ON DATABASE lab_billing FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_billing TO portal_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO portal_app;

-- 読める列: 証明書に載せる項目とセッションの照合に要る列だけ（login_email・plan_name は読めない）
GRANT SELECT (customer_id, full_name, postal_address, phone_number) ON lab_customers TO portal_app;
GRANT SELECT (session_token, customer_id, expires_at) ON lab_sessions TO portal_app;
GRANT SELECT (cert_id, customer_id, billing_month, data_usage_gb, total_fee_yen, line_items) ON payment_certificates TO portal_app;

-- 取得記録は追記だけ（読み取り・更新・削除はできない）
GRANT INSERT (actor_customer_id, cert_ref, decision, http_status) ON certificate_access_logs TO portal_app;
GRANT USAGE ON SEQUENCE certificate_access_logs_log_id_seq TO portal_app;

-- 大量取得の抑止: 追記と窓の中の件数を数えるための読み取りだけ
GRANT INSERT (customer_id, cert_id) ON certificate_request_events TO portal_app;
GRANT SELECT (customer_id, cert_id, requested_at) ON certificate_request_events TO portal_app;
GRANT USAGE ON SEQUENCE certificate_request_events_event_id_seq TO portal_app;

-- portal_staff_secrets には何も許可しない
