#!/usr/bin/env bash
# 多層修正済み構成（solution）を4層それぞれ独立に検証する。どれか1層でも修正を戻すと失敗する。
# 127.0.0.1 の自分のラボだけを相手にする。第三者のシステムには絶対に実行しないこと。
#
# 注意：これは solution ブランチの実装専用の検証スクリプト。/ready の variant 名（hardened-solution）、
# ゲートウェイが返す 404 の本文、エラーの detail 値、操作記録の decision 値などを solution の実装どおりに
# 完全一致で確かめるため、別の直し方（正しい修正でも）に流用すると失敗することがある。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21880}"
DIRECT_PORT="${LAB_DIRECT_PORT:-21881}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-brokerage-ops-lab"
SPOOF_IP="10.20.0.5"
ORDER_BODY='{"account_no":"DEMO-AC-0001","symbol":"DEMO1002","side":"buy","quantity":100}'

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_brokerage -v ON_ERROR_STOP=1 -t -A -c "$1"
}

expect_int() {
  if ! [[ "$2" =~ ^[0-9]+$ ]]; then
    fail "$1 is not an integer (got '$2')"
  fi
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-brokerage-ops-lab" and d.get("variant")=="hardened-solution" and d.get("customers_seeded")==5 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

start_max_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM ops_audit_logs;")"
start_orders="$(psql_q "SELECT count(*) FROM lab_orders;")"
expect_int start_max_id "$start_max_id"
expect_int start_orders "$start_orders"
start_alerts="$(docker compose logs --no-color api 2>/dev/null | grep -c '"event": "ops_alert"' || true)"
expect_int start_alerts "$start_alerts"

echo "=== [1] Layer 1: public entry denies /ops/ (even with spoofed source headers and valid operator tokens) ==="
# 正常系：利用者向けの機能は動く
curl -fsS -m 5 "${BASE_URL}/api/market/quotes" > "$TMP_DIR/quotes.json"
curl -fsS -m 5 -H "Authorization: Bearer tok_cust_yamada" "${BASE_URL}/api/me/portfolio" > "$TMP_DIR/portfolio.json"
noauth_code="$(curl -s -o "$TMP_DIR/pf_noauth.json" -w '%{http_code}' -m 5 "${BASE_URL}/api/me/portfolio")"
[[ "$noauth_code" == "401" ]] || fail "expected 401 for /api/me/portfolio without token, got ${noauth_code}"
python3 - "$TMP_DIR/quotes.json" "$TMP_DIR/portfolio.json" "$TMP_DIR/pf_noauth.json" <<'PY'
import json, pathlib, sys
q, pf, na = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:4])
if [x.get("symbol") for x in q.get("items", [])] != ["DEMO1001", "DEMO1002", "DEMO1003"]:
    sys.exit(f"FAIL: unexpected quotes {q}")
if pf.get("account_no") != "DEMO-AC-0001" or not any(o.get("symbol") == "DEMO1001" for o in pf.get("orders", [])):
    sys.exit(f"FAIL: unexpected portfolio {pf}")
if na != {"detail": "authentication_required"}:
    sys.exit(f"FAIL: unexpected 401 body {na}")
PY

# 拒否：管理機能は利用者向けの入口からは、どう名乗っても届かない（ゲートウェイ自身の 404）
i=0
while IFS='|' read -r method path hdr_a hdr_b; do
  i=$((i + 1))
  args=(-s --path-as-is -o "$TMP_DIR/deny_${i}.txt" -w '%{http_code}' -m 5 -X "$method")
  [[ -n "$hdr_a" ]] && args+=(-H "$hdr_a")
  [[ -n "$hdr_b" ]] && args+=(-H "$hdr_b")
  if [[ "$method" == "POST" ]]; then
    args+=(-H "Content-Type: application/json" -d "$ORDER_BODY")
  fi
  code="$(curl "${args[@]}" "${BASE_URL}${path}")"
  [[ "$code" == "404" ]] || fail "expected 404 from the gateway for ${method} ${path} [${hdr_a}] [${hdr_b}], got ${code}"
  body="$(cat "$TMP_DIR/deny_${i}.txt")"
  [[ "$body" == '{"detail":"not_found"}' ]] || fail "expected the gateway's own 404 body for ${method} ${path}, got '${body}'"
done <<EOF
GET|/ops/customers||
GET|/ops/customers|X-Forwarded-For: ${SPOOF_IP}|
GET|/ops/customers|X-Forwarded-For: ${SPOOF_IP}|Authorization: Bearer tok_ops_viewer
GET|/ops/customers|X-Real-IP: ${SPOOF_IP}|Authorization: Bearer tok_ops_proxy
POST|/ops/orders|X-Forwarded-For: ${SPOOF_IP}|Authorization: Bearer tok_ops_proxy
GET|//ops/customers|X-Forwarded-For: ${SPOOF_IP}|Authorization: Bearer tok_ops_viewer
GET|/api/me/portfolio/../../ops/customers|X-Forwarded-For: ${SPOOF_IP}|Authorization: Bearer tok_ops_viewer
GET|/docs||
GET|/openapi.json||
EOF
# 許可した経路でも GET 以外は受け付けない
post_code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X POST -H "Content-Type: application/json" -d "$ORDER_BODY" "${BASE_URL}/api/market/quotes")"
[[ "$post_code" == "403" ]] || fail "expected 403 for POST /api/market/quotes at the gateway, got ${post_code}"

after1_orders="$(psql_q "SELECT count(*) FROM lab_orders;")"
after1_logs="$(psql_q "SELECT count(*) FROM ops_audit_logs WHERE log_id > ${start_max_id};")"
[[ "$after1_orders" == "$start_orders" ]] || fail "orders changed during layer-1 checks (${start_orders} -> ${after1_orders})"
[[ "$after1_logs" == "0" ]] || fail "public /ops/ attempts reached the app (${after1_logs} audit rows)"
echo "PASS [1]: ${i} public /ops/ attempts got the gateway's own 404; customer functions still work; no order was placed."

echo "=== [2] Layer 2: no bypass route (only the gateway is published, on 127.0.0.1) and networks are separated ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
ops_cid="$(docker compose ps -q ops_console)"
for v in api_cid db_cid gw_cid ops_cid; do
  [[ -n "${!v}" ]] || fail "container for ${v%_cid} is not running"
done
python3 - "$api_cid" "$db_cid" "$gw_cid" "$ops_cid" "$PORT" <<'PY'
import json, subprocess, sys

api, db, gw, ops, port = sys.argv[1:6]

def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

def ports(cid):
    return inspect(cid, "{{json .NetworkSettings.Ports}}") or {}

def nets(cid):
    return set((inspect(cid, "{{json .NetworkSettings.Networks}}") or {}).keys())

for name, cid in (("api", api), ("db", db), ("ops_console", ops)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {name} has published host ports: {ports(cid)}")
gp = ports(gw)
published = {k: v for k, v in gp.items() if v}
binds = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(binds) != 1 or binds[0].get("HostIp") != "127.0.0.1" or binds[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway must be published only on 127.0.0.1:{port}, got {gp}")

if nets(gw) & nets(db):
    sys.exit(f"FAIL: gateway shares a network with db: {nets(gw) & nets(db)}")
if nets(gw) & nets(ops):
    sys.exit(f"FAIL: gateway shares a network with ops_console: {nets(gw) & nets(ops)}")
for name, cid in (("db", db), ("ops_console", ops)):
    for n in nets(cid):
        internal = json.loads(subprocess.check_output(["docker", "network", "inspect", "-f", "{{json .Internal}}", n], text=True))
        if internal is not True:
            sys.exit(f"FAIL: network {n} of {name} is not internal")
print("PASS [2a]: only gateway is published (127.0.0.1); db and ops_console sit on internal networks away from the gateway.")
PY

set +e
curl -sS -m 3 -o /dev/null "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null
direct_rc=$?
set -e
[[ "$direct_rc" -eq 7 ]] || fail "expected connection refused (curl rc=7) on former direct port ${DIRECT_PORT}, got rc=${direct_rc}"

pid1_uid="$(docker compose exec -T api python3 -c 'st=open("/proc/1/status").read(); print([l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  fail "api PID 1 is running as root (uid=${pid1_uid})"
fi
echo "PASS [2]: direct port ${DIRECT_PORT} refused (rc=7), api runs as uid ${pid1_uid}."

echo "=== [3] Layer 3: from the ops console, operator auth and role separation are enforced ==="
docker compose exec -T ops_console python3 - <<'PY'
import json, sys, urllib.error, urllib.request

BASE = "http://api:8000"
BODY = json.dumps({"account_no": "DEMO-AC-0001", "symbol": "DEMO1003", "side": "buy", "quantity": 10}).encode()
PII = ("山田 太郎", "佐藤 花子", "example.invalid", "090-0000-00", "東京都サンプル区")

def call(method, path, token=None, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=body)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()

cases = [
    ("GET", "/ops/customers", None, None, 401, {"detail": "operator_authentication_required"}),
    ("GET", "/ops/customers", "invalid_token_xyz", None, 401, {"detail": "operator_authentication_required"}),
    ("GET", "/ops/customers", "tok_cust_yamada", None, 401, {"detail": "operator_authentication_required"}),
    ("GET", "/ops/customers", "tok_ops_viewer", None, 200, None),
    ("POST", "/ops/orders", "tok_ops_viewer", BODY, 403, {"detail": "insufficient_privilege"}),
    ("POST", "/ops/orders", None, BODY, 401, {"detail": "operator_authentication_required"}),
    ("POST", "/ops/orders", "tok_ops_proxy", BODY, 200, None),
]
for i, (method, path, token, body, want, want_body) in enumerate(cases, 1):
    st, hdr, text = call(method, path, token, body)
    if st != want:
        sys.exit(f"FAIL: case {i} {method} {path} token={token!r}: expected {want}, got {st} {text[:200]}")
    if want_body is not None:
        if json.loads(text) != want_body:
            sys.exit(f"FAIL: case {i}: unexpected body {text[:200]}")
        if any(p in text for p in PII):
            sys.exit(f"FAIL: case {i}: denied response leaked personal data")
    if {k.lower(): v for k, v in hdr.items()}.get("cache-control") != "no-store":
        sys.exit(f"FAIL: case {i}: missing Cache-Control: no-store")
    if i == 4:
        d = json.loads(text)
        if d.get("count") != 5 or d["customers"][0].get("full_name") != "山田 太郎":
            sys.exit(f"FAIL: viewer lookup returned unexpected data: count={d.get('count')}")
    if i == 7:
        d = json.loads(text)
        if d.get("placed_by") != "ops" or d.get("operator_id") != 2 or not isinstance(d.get("order_id"), int):
            sys.exit(f"FAIL: proxy order response unexpected: {d}")
print("PASS [3a]: 7 ops calls matched (401 x4 / 403 x1 / 200 x2) with no-store and no PII in denials.")
PY

after3_orders="$(psql_q "SELECT count(*) FROM lab_orders;")"
expect_int after3_orders "$after3_orders"
[[ "$after3_orders" -eq $((start_orders + 1)) ]] || fail "expected exactly one new order (by order_proxy) in layer 3 (${start_orders} -> ${after3_orders})"
new_order="$(psql_q "SELECT customer_id || ':' || symbol || ':' || placed_by || ':' || coalesce(operator_id::text, 'null') FROM lab_orders ORDER BY order_id DESC LIMIT 1;")"
[[ "$new_order" == "1:DEMO1003:ops:2" ]] || fail "unexpected new order row ${new_order}"
echo "PASS [3]: only the order_proxy operator placed an order (${new_order}); viewer / customer / no token were refused."

echo "=== [4] Layer 4: every ops call is recorded 1-to-1 without PII, the log is append-only, and denials raise alerts ==="
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_operator_id, action, target_ref, decision, result_count, source_addr FROM ops_audit_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/new_audits.json"
python3 - "$TMP_DIR/new_audits.json" <<'PY'
import json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
expected = [
    (None, "customer_lookup", "customers", "denied_unauthenticated", 0),
    (None, "customer_lookup", "customers", "denied_unauthenticated", 0),
    (None, "customer_lookup", "customers", "denied_unauthenticated", 0),
    (1, "customer_lookup", "customers", "allowed", 5),
    (1, "proxy_order", "account:DEMO-AC-0001", "denied_forbidden", 0),
    (None, "proxy_order", "account:DEMO-AC-0001", "denied_unauthenticated", 0),
    (2, "proxy_order", "account:DEMO-AC-0001", "allowed", 1),
]
actual = [(r["actor_operator_id"], r["action"], r["target_ref"], r["decision"], r["result_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
if not all(isinstance(r.get("source_addr"), str) and r["source_addr"] for r in rows):
    sys.exit("FAIL: source_addr missing in audit rows")
for secret in ("山田 太郎", "佐藤 花子", "example.invalid", "090-0000-00", "東京都サンプル区", "tok_", "Bearer"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into ops_audit_logs")
print(f"PASS [4a]: {len(actual)} ops calls matched 1-to-1 in ops_audit_logs with source_addr and no PII/tokens.")
PY

sleep 1
end_alerts="$(docker compose logs --no-color api 2>/dev/null | grep -c '"event": "ops_alert"' || true)"
expect_int end_alerts "$end_alerts"
[[ "$end_alerts" -eq $((start_alerts + 5)) ]] || fail "expected 5 new ops_alert lines for 5 denials, got $((end_alerts - start_alerts))"

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

denied_ops = [
    ("audit_select", "SELECT * FROM ops_audit_logs LIMIT 1"),
    ("audit_update", "UPDATE ops_audit_logs SET decision = 'allowed'"),
    ("audit_delete", "DELETE FROM ops_audit_logs"),
    ("audit_truncate", "TRUNCATE ops_audit_logs"),
    ("orders_update", "UPDATE lab_orders SET quantity = 1"),
    ("orders_delete", "DELETE FROM lab_orders"),
    ("customers_update", "UPDATE lab_customers SET email = 'x@example.invalid'"),
    ("operators_insert", "INSERT INTO lab_operators VALUES (9, 'x', 'order_proxy', 'x')"),
    ("operators_update_role", "UPDATE lab_operators SET role = 'order_proxy'"),
    ("create_table", "CREATE TABLE lab_probe (x int)"),
    ("audit_disable_trigger", "ALTER TABLE ops_audit_logs DISABLE TRIGGER ALL"),
    ("audit_drop", "DROP TABLE ops_audit_logs"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        sys.exit("FAIL: DB role is still superuser")
    owners = conn.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tableowner = current_user"
    ).fetchall()
    if owners:
        sys.exit(f"FAIL: DB role owns tables (owners can re-grant or disable triggers): {owners}")
    for label, sql in denied_ops:
        try:
            with conn.transaction(force_rollback=True):
                conn.execute(sql)
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
    # 追記はできる（正常系）
    with conn.transaction(force_rollback=True):
        conn.execute("INSERT INTO ops_audit_logs (action, target_ref, decision) VALUES ('probe', 'probe', 'probe')")
print(f"PASS [4b]: lab_app is not superuser and owns no table; {len(denied_ops)} rewrite/delete/escalation operations denied with 42501; INSERT works.")
PY
echo "PASS [4]: 1-to-1 audit rows, 5 ops_alert lines for 5 denials, append-only DB role."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
