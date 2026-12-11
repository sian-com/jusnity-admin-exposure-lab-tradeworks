-- 教材用の架空ネット証券デモ（多層修正済み）。氏名・連絡先・口座はすべて架空。
-- 層4：アプリ接続ロール lab_app は非スーパーユーザー。表の所有者は postgres のままにし、必要な権限だけを末尾で与える
CREATE ROLE lab_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD 'lab_app_demo_pass';

CREATE TABLE lab_instruments (
    symbol TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    last_price INTEGER NOT NULL CHECK (last_price > 0)
);

INSERT INTO lab_instruments (symbol, display_name, last_price) VALUES
    ('DEMO1001', 'サンプル電機（架空銘柄）', 1520),
    ('DEMO1002', '架空精機（架空銘柄）', 2380),
    ('DEMO1003', 'テスト商事（架空銘柄）', 910);

CREATE TABLE lab_customers (
    customer_id INTEGER PRIMARY KEY,
    account_no TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    address TEXT NOT NULL,
    login_token_sha256 TEXT NOT NULL UNIQUE
);

INSERT INTO lab_customers (customer_id, account_no, full_name, email, phone, address, login_token_sha256) VALUES
    (1, 'DEMO-AC-0001', '山田 太郎', 'taro.yamada@example.invalid', '090-0000-0011', '東京都サンプル区1-1-1', encode(sha256('tok_cust_yamada'::bytea), 'hex')),
    (2, 'DEMO-AC-0002', '佐藤 花子', 'hanako.sato@example.invalid', '090-0000-0012', '東京都サンプル区2-2-2', encode(sha256('tok_cust_sato'::bytea), 'hex')),
    (3, 'DEMO-AC-0003', '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0013', '東京都サンプル区3-3-3', encode(sha256('tok_cust_suzuki'::bytea), 'hex')),
    (4, 'DEMO-AC-0004', '高橋 美咲', 'misaki.takahashi@example.invalid', '090-0000-0014', '東京都サンプル区4-4-4', encode(sha256('tok_cust_takahashi'::bytea), 'hex')),
    (5, 'DEMO-AC-0005', '田中 健太', 'kenta.tanaka@example.invalid', '090-0000-0015', '東京都サンプル区5-5-5', encode(sha256('tok_cust_tanaka'::bytea), 'hex'));

-- 運用担当（架空）。viewer は顧客照会だけ、order_proxy は注文代行もできる、という役割の想定
CREATE TABLE lab_operators (
    operator_id INTEGER PRIMARY KEY,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'order_proxy')),
    api_token_sha256 TEXT NOT NULL UNIQUE
);

INSERT INTO lab_operators (operator_id, display_name, role, api_token_sha256) VALUES
    (1, '運用担当A（照会）', 'viewer', encode(sha256('tok_ops_viewer'::bytea), 'hex')),
    (2, '運用担当B（注文代行）', 'order_proxy', encode(sha256('tok_ops_proxy'::bytea), 'hex'));

CREATE TABLE lab_orders (
    order_id BIGSERIAL PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES lab_customers(customer_id),
    symbol TEXT NOT NULL REFERENCES lab_instruments(symbol),
    side TEXT NOT NULL CHECK (side IN ('buy', 'sell')),
    quantity INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 10000),
    placed_by TEXT NOT NULL CHECK (placed_by IN ('customer', 'ops')),
    operator_id INTEGER REFERENCES lab_operators(operator_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO lab_orders (customer_id, symbol, side, quantity, placed_by) VALUES
    (1, 'DEMO1001', 'buy', 100, 'customer'),
    (2, 'DEMO1002', 'sell', 50, 'customer');

-- 管理機能の操作記録（許可・拒否の両方を追記する。アプリからは書き換え・削除できない）
CREATE TABLE ops_audit_logs (
    log_id BIGSERIAL PRIMARY KEY,
    logged_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_operator_id INTEGER,
    action TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL,
    result_count INTEGER NOT NULL DEFAULT 0,
    source_addr TEXT
);

-- ---- 層4：最小権限（アプリは必要な表・列だけを読み、注文と操作記録は追記だけ） ----
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app;

GRANT SELECT (symbol, display_name, last_price) ON lab_instruments TO lab_app;
GRANT SELECT (customer_id, account_no, full_name, email, phone, address, login_token_sha256) ON lab_customers TO lab_app;
GRANT SELECT (operator_id, role, api_token_sha256) ON lab_operators TO lab_app;
GRANT SELECT (order_id, customer_id, symbol, side, quantity, placed_by) ON lab_orders TO lab_app;
GRANT INSERT (customer_id, symbol, side, quantity, placed_by, operator_id) ON lab_orders TO lab_app;
GRANT USAGE ON SEQUENCE lab_orders_order_id_seq TO lab_app;

-- 操作記録は追記（INSERT）だけ。アプリのロールからは閲覧・書き換え・削除できない
GRANT INSERT (actor_operator_id, action, target_ref, decision, result_count, source_addr) ON ops_audit_logs TO lab_app;
GRANT USAGE ON SEQUENCE ops_audit_logs_log_id_seq TO lab_app;
