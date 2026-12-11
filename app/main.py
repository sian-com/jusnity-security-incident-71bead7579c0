"""教材用の会員ポータル（支払い証明書のダウンロード）。架空データのみを扱う。

solution ブランチの修正:
  層1 認可: 証明書は持ち主のセッションにだけ返す（持ち主でない・存在しない番号は同じ 404、未ログインは 401）
  層2 大量取得の抑止: 1人の顧客が10分以内に6件以上の異なる証明書番号を要求したら 429
  層3 構成・DB権限: docker-compose.yml / db/init.sql / Dockerfile 側で対応（直通ポート閉鎖・最小権限・非 root）
  層4 記録: 取得の許可・拒否を、個人情報とトークンを含めずに certificate_access_logs へ記録
"""
import json
import os

import psycopg
from fastapi import FastAPI, Header, Path, Request
from fastapi.responses import JSONResponse, Response

SERVICE = "jusnity-billing-cert-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]

# 層2: 1人の顧客が RATE_WINDOW_MIN 分以内に RATE_MAX_DISTINCT 件を超える異なる証明書番号を要求したら止める
RATE_WINDOW_MIN = 10
RATE_MAX_DISTINCT = 5

app = FastAPI(title="Lab Billing Portal", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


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


def record_access(conn, actor: int | None, cert_id: int, decision: str, status: int) -> None:
    # 層4: 個人情報（氏名・住所・電話番号）とトークンは記録しない
    conn.execute(
        "INSERT INTO certificate_access_logs (actor_customer_id, cert_ref, decision, http_status) "
        "VALUES (%s, %s, %s, %s)",
        (actor, f"cert:{cert_id}", decision, status),
    )


def too_many_distinct_requests(conn, actor: int, cert_id: int) -> bool:
    # 層2: 要求を記録してから、窓の中の異なる証明書番号の数を数える（持ち主かどうかに関係なく数える）
    conn.execute(
        "INSERT INTO certificate_request_events (customer_id, cert_id) VALUES (%s, %s)",
        (actor, cert_id),
    )
    n = conn.execute(
        "SELECT count(DISTINCT cert_id) FROM certificate_request_events "
        "WHERE customer_id = %s AND requested_at > now() - make_interval(mins => %s)",
        (actor, RATE_WINDOW_MIN),
    ).fetchone()[0]
    return n > RATE_MAX_DISTINCT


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
            return JSONResponse({"detail": "authentication_required"}, status_code=401,
                                headers={"WWW-Authenticate": "Bearer"})
        rows = conn.execute(
            "SELECT cert_id, billing_month, total_fee_yen FROM payment_certificates "
            "WHERE customer_id = %s ORDER BY cert_id",
            (actor,),
        ).fetchall()
    return {"certificates": [{"cert_id": r[0], "billing_month": r[1], "total_fee_yen": r[2]} for r in rows]}


@app.get("/api/certificates/{cert_id}/download")
def download_certificate(
    cert_id: int = Path(ge=1, le=2147483647),
    authorization: str | None = Header(default=None),
):
    try:
        with connect() as conn:
            actor = resolve_customer(conn, authorization)
            if actor is None:
                record_access(conn, None, cert_id, "denied_unauthenticated", 401)
                return JSONResponse({"detail": "authentication_required"}, status_code=401,
                                    headers={"WWW-Authenticate": "Bearer"})

            if too_many_distinct_requests(conn, actor, cert_id):
                record_access(conn, actor, cert_id, "denied_rate_limited", 429)
                return JSONResponse({"detail": "too_many_certificate_requests"}, status_code=429,
                                    headers={"Retry-After": str(RATE_WINDOW_MIN * 60)})

            # 層1: 証明書番号とログイン中の顧客の両方で検索する
            row = conn.execute(
                "SELECT c.cert_id, c.billing_month, c.data_usage_gb, c.total_fee_yen, c.line_items, "
                "       cu.full_name, cu.postal_address, cu.phone_number "
                "FROM payment_certificates c JOIN lab_customers cu ON cu.customer_id = c.customer_id "
                "WHERE c.cert_id = %s AND c.customer_id = %s",
                (cert_id, actor),
            ).fetchone()
            if row is None:
                # 持ち主でない番号と存在しない番号を区別しない（番号の存在を推測させない）
                record_access(conn, actor, cert_id, "denied_not_found_or_not_owner", 404)
                return JSONResponse({"detail": "certificate_not_found"}, status_code=404)

            body = render_certificate(row)
            # 記録できなければ返さない（記録のない取得を作らない）
            record_access(conn, actor, cert_id, "allowed", 200)
    except psycopg.Error:
        return JSONResponse({"detail": "service_unavailable"}, status_code=503)
    return Response(
        body,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="payment_certificate_{cert_id}.txt"'},
    )
