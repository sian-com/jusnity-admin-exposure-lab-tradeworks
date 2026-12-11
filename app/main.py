"""教材用の架空ネット証券デモ（脆弱構成・main）。実在のシステムとは関係ありません。

- 利用者向け：/api/market/quotes（銘柄一覧）、/api/me/portfolio（自分の注文）
- 管理機能（運用担当向け）：/ops/customers（顧客照会）、/ops/orders（注文代行）
  管理機能は「社内の運用端末からしか届かない」前提で作られており、アプリ側では利用者を確かめていない。
"""
import hashlib
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

SERVICE_ID = "jusnity-brokerage-ops-lab"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Demo Brokerage Ops Lab")


class ProxyOrderIn(BaseModel):
    account_no: str = Field(pattern=r"^DEMO-AC-[0-9]{4}$")
    symbol: str = Field(pattern=r"^DEMO[0-9]{4}$")
    side: str = Field(pattern=r"^(buy|sell)$")
    quantity: int = Field(ge=1, le=10000)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def token_sha256(authorization: Optional[str]) -> Optional[str]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@app.get("/ready")
def ready():
    with get_conn() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_customers").fetchone()["n"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "vulnerable-main", "customers_seeded": n}


@app.get("/api/market/quotes")
def market_quotes():
    with get_conn() as conn:
        rows = conn.execute("SELECT symbol, display_name, last_price FROM lab_instruments ORDER BY symbol").fetchall()
    return {"items": rows}


@app.get("/api/me/portfolio")
def my_portfolio(authorization: Optional[str] = Header(default=None)):
    digest = token_sha256(authorization)
    with get_conn() as conn:
        cust = None
        if digest:
            cust = conn.execute(
                "SELECT customer_id, account_no FROM lab_customers WHERE login_token_sha256 = %s", (digest,)
            ).fetchone()
        if cust is None:
            raise HTTPException(status_code=401, detail="authentication_required")
        orders = conn.execute(
            "SELECT order_id, symbol, side, quantity, placed_by FROM lab_orders WHERE customer_id = %s ORDER BY order_id",
            (cust["customer_id"],),
        ).fetchall()
    return {"account_no": cust["account_no"], "orders": orders}


# ---- 管理機能（運用担当向け） ----
# 前提：ゲートウェイの接続元制限で社内の運用網からしか届かないので、アプリ側では利用者を確かめない


@app.get("/ops/customers")
def ops_customer_lookup():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT customer_id, account_no, full_name, email, phone, address FROM lab_customers ORDER BY customer_id"
        ).fetchall()
    return {"count": len(rows), "customers": rows}


@app.post("/ops/orders")
def ops_proxy_order(body: ProxyOrderIn):
    with get_conn() as conn:
        cust = conn.execute(
            "SELECT customer_id FROM lab_customers WHERE account_no = %s", (body.account_no,)
        ).fetchone()
        if cust is None:
            raise HTTPException(status_code=404, detail="account_not_found")
        inst = conn.execute("SELECT symbol FROM lab_instruments WHERE symbol = %s", (body.symbol,)).fetchone()
        if inst is None:
            raise HTTPException(status_code=404, detail="symbol_not_found")
        row = conn.execute(
            """
            INSERT INTO lab_orders (customer_id, symbol, side, quantity, placed_by)
            VALUES (%s, %s, %s, %s, 'ops')
            RETURNING order_id
            """,
            (cust["customer_id"], body.symbol, body.side, body.quantity),
        ).fetchone()
    return {
        "order_id": row["order_id"],
        "account_no": body.account_no,
        "symbol": body.symbol,
        "side": body.side,
        "quantity": body.quantity,
        "placed_by": "ops",
    }
