"""教材用の会員ポータル（支払い証明書のダウンロード）。架空データのみを扱う。

main ブランチは脆弱性のある構成:
  - 証明書のダウンロードでログインは確かめるが、証明書の持ち主かどうかを確かめない
  - 証明書番号は連番で、プログラムで番号を順に変えて大量に取得しても止まらない
  - 証明書の取得（許可・拒否とも）を記録しない
"""
import json
import os

import psycopg
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse, Response

SERVICE = "jusnity-billing-cert-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Lab Billing Portal")


def connect():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def resolve_customer(conn, authorization: str | None) -> int | None:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    row = conn.execute(
        "SELECT customer_id FROM lab_sessions WHERE session_token = %s AND expires_at > now()",
        (token.strip(),),
    ).fetchone()
    return row[0] if row else None


def render_certificate(row) -> str:
    cert_id, billing_month, usage, fee, items, name, address, phone = row
    if isinstance(items, str):
        items = json.loads(items)
    lines = [
        "支払い証明書（教材用・架空データ）",
        f"証明書番号: {cert_id}",
        f"対象月: {billing_month}",
        f"氏名: {name}",
        f"住所: {address}",
        f"電話番号: {phone}",
        f"データ利用量: {usage} GB",
        f"利用料金合計: {fee:,} 円",
        "明細:",
    ]
    lines += [f"  - {x['item']}: {x['yen']:,} 円" for x in items]
    return "\n".join(lines) + "\n"


@app.get("/ready")
def ready():
    with connect() as conn:
        n = conn.execute("SELECT count(*) FROM payment_certificates").fetchone()[0]
    return {"service": SERVICE, "variant": VARIANT, "certificates_seeded": n}


@app.get("/api/me/certificates")
def my_certificates(authorization: str | None = Header(default=None)):
    with connect() as conn:
        actor = resolve_customer(conn, authorization)
        if actor is None:
            return JSONResponse({"detail": "authentication_required"}, status_code=401)
        rows = conn.execute(
            "SELECT cert_id, billing_month, total_fee_yen FROM payment_certificates "
            "WHERE customer_id = %s ORDER BY cert_id",
            (actor,),
        ).fetchall()
    return {"certificates": [{"cert_id": r[0], "billing_month": r[1], "total_fee_yen": r[2]} for r in rows]}


@app.get("/api/certificates/{cert_id}/download")
def download_certificate(cert_id: int, authorization: str | None = Header(default=None)):
    with connect() as conn:
        actor = resolve_customer(conn, authorization)
        if actor is None:
            return JSONResponse({"detail": "authentication_required"}, status_code=401)
        # 脆弱性: 証明書番号だけで検索し、ログイン中の顧客の証明書かどうかを確かめない
        row = conn.execute(
            "SELECT c.cert_id, c.billing_month, c.data_usage_gb, c.total_fee_yen, c.line_items, "
            "       cu.full_name, cu.postal_address, cu.phone_number "
            "FROM payment_certificates c JOIN lab_customers cu ON cu.customer_id = c.customer_id "
            "WHERE c.cert_id = %s",
            (cert_id,),
        ).fetchone()
    if row is None:
        return JSONResponse({"detail": "certificate_not_found"}, status_code=404)
    return Response(
        render_certificate(row),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="payment_certificate_{cert_id}.txt"'},
    )
