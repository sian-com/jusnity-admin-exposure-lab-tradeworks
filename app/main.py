"""教材用の架空ネット証券デモ（多層修正済み・solution）。実在のシステムとは関係ありません。

- 利用者向け：/api/market/quotes（銘柄一覧）、/api/me/portfolio（自分の注文）
- 管理機能（運用担当向け）：/ops/customers（顧客照会）、/ops/orders（注文代行）
  層1・層2（ゲートウェイと Compose）で利用者向けの入口から外したうえで、
  層3としてアプリ側でも運用担当トークンと役割を確かめ、層4として許可・拒否の両方を記録する。
"""
import hashlib
import json
import logging
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

SERVICE_ID = "jusnity-brokerage-ops-lab"
DATABASE_URL = os.environ["DATABASE_URL"]

logger = logging.getLogger("lab_app")
app = FastAPI(title="Demo Brokerage Ops Lab", docs_url=None, redoc_url=None, openapi_url=None)

# 役割ごとに使える管理機能（必要最小限の権限）
ROLE_PERMISSIONS = {
    "customer_lookup": {"viewer", "order_proxy"},
    "proxy_order": {"order_proxy"},
}
NO_STORE = {"Cache-Control": "no-store"}


class ProxyOrderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    account_no: str = Field(pattern=r"^DEMO-AC-[0-9]{4}$")
    symbol: str = Field(pattern=r"^DEMO[0-9]{4}$")
    side: str = Field(pattern=r"^(buy|sell)$")
    quantity: int = Field(ge=1, le=10000)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def token_sha256(authorization: Optional[str]) -> Optional[str]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def authenticate_operator(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    digest = token_sha256(authorization)
    if digest is None:
        return None
    return conn.execute(
        "SELECT operator_id, role FROM lab_operators WHERE api_token_sha256 = %s", (digest,)
    ).fetchone()


def record_ops_event(
    conn: psycopg.Connection,
    request: Request,
    actor_operator_id: Optional[int],
    action: str,
    target_ref: str,
    decision: str,
    result_count: int,
) -> None:
    """管理機能の呼び出しを追記して確定する（氏名・連絡先・トークンは書かない）。拒否は通知行も出す。

    同じ接続で未確定の変更（注文など）があれば、記録と同じトランザクションでまとめて確定する。
    記録の追記に失敗したときは変更ごと取り消され、記録の無い注文は残らない。
    """
    source_addr = request.client.host if request.client else "unknown"
    conn.execute(
        """
        INSERT INTO ops_audit_logs (actor_operator_id, action, target_ref, decision, result_count, source_addr)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (actor_operator_id, action, target_ref[:80], decision, result_count, source_addr[:64]),
    )
    conn.commit()
    if decision.startswith("denied"):
        print(
            json.dumps(
                {"event": "ops_alert", "action": action, "decision": decision,
                 "actor_operator_id": actor_operator_id, "source_addr": source_addr},
                ensure_ascii=False,
            ),
            flush=True,
        )


def require_operator(conn, request: Request, authorization: Optional[str], action: str, target_ref: str) -> dict:
    op = authenticate_operator(conn, authorization)
    if op is None:
        record_ops_event(conn, request, None, action, target_ref, "denied_unauthenticated", 0)
        raise HTTPException(
            status_code=401,
            detail="operator_authentication_required",
            headers={**NO_STORE, "WWW-Authenticate": "Bearer"},
        )
    if op["role"] not in ROLE_PERMISSIONS[action]:
        record_ops_event(conn, request, op["operator_id"], action, target_ref, "denied_forbidden", 0)
        raise HTTPException(status_code=403, detail="insufficient_privilege", headers=NO_STORE)
    return op


@app.get("/ready")
def ready():
    with get_conn() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_customers").fetchone()["n"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "hardened-solution", "customers_seeded": n}


@app.get("/api/market/quotes")
def market_quotes():
    with get_conn() as conn:
        rows = conn.execute("SELECT symbol, display_name, last_price FROM lab_instruments ORDER BY symbol").fetchall()
    return {"items": rows}


@app.get("/api/me/portfolio")
def my_portfolio(response: Response, authorization: Optional[str] = Header(default=None)):
    digest = token_sha256(authorization)
    with get_conn() as conn:
        cust = None
        if digest:
            cust = conn.execute(
                "SELECT customer_id, account_no FROM lab_customers WHERE login_token_sha256 = %s", (digest,)
            ).fetchone()
        if cust is None:
            raise HTTPException(status_code=401, detail="authentication_required", headers=NO_STORE)
        orders = conn.execute(
            "SELECT order_id, symbol, side, quantity, placed_by FROM lab_orders WHERE customer_id = %s ORDER BY order_id",
            (cust["customer_id"],),
        ).fetchall()
    response.headers.update(NO_STORE)
    return {"account_no": cust["account_no"], "orders": orders}


# ---- 管理機能（運用担当向け）：ネットワークの制限だけに頼らず、アプリ側でも運用担当と役割を確かめる ----


@app.get("/ops/customers")
def ops_customer_lookup(request: Request, response: Response, authorization: Optional[str] = Header(default=None)):
    action, target_ref = "customer_lookup", "customers"
    with get_conn() as conn:
        op = require_operator(conn, request, authorization, action, target_ref)
        rows = conn.execute(
            "SELECT customer_id, account_no, full_name, email, phone, address FROM lab_customers ORDER BY customer_id"
        ).fetchall()
        record_ops_event(conn, request, op["operator_id"], action, target_ref, "allowed", len(rows))
    response.headers.update(NO_STORE)
    return {"count": len(rows), "customers": rows}


@app.post("/ops/orders")
def ops_proxy_order(
    body: ProxyOrderIn, request: Request, response: Response, authorization: Optional[str] = Header(default=None)
):
    action, target_ref = "proxy_order", f"account:{body.account_no}"
    with get_conn() as conn:
        op = require_operator(conn, request, authorization, action, target_ref)
        cust = conn.execute(
            "SELECT customer_id FROM lab_customers WHERE account_no = %s", (body.account_no,)
        ).fetchone()
        inst = conn.execute("SELECT symbol FROM lab_instruments WHERE symbol = %s", (body.symbol,)).fetchone()
        if cust is None or inst is None:
            record_ops_event(conn, request, op["operator_id"], action, target_ref, "rejected_not_found", 0)
            raise HTTPException(status_code=404, detail="account_or_symbol_not_found", headers=NO_STORE)
        row = conn.execute(
            """
            INSERT INTO lab_orders (customer_id, symbol, side, quantity, placed_by, operator_id)
            VALUES (%s, %s, %s, %s, 'ops', %s)
            RETURNING order_id
            """,
            (cust["customer_id"], body.symbol, body.side, body.quantity, op["operator_id"]),
        ).fetchone()
        # 注文と操作記録を1つのトランザクションで確定する（ここでは commit しない）
        record_ops_event(conn, request, op["operator_id"], action, target_ref, "allowed", 1)
    response.headers.update(NO_STORE)
    return {
        "order_id": row["order_id"],
        "account_no": body.account_no,
        "symbol": body.symbol,
        "side": body.side,
        "quantity": body.quantity,
        "placed_by": "ops",
        "operator_id": op["operator_id"],
    }
