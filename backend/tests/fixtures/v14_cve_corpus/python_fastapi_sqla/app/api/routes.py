from app.services.loader import (
    load_report_payload,
    parse_unsafe_yaml,
    query_document_safe,
    save_report_template,
)
from app.services.safe_loader import parse_safe_yaml
from fastapi import APIRouter, Depends, HTTPException

from app.models import Wallet

router = APIRouter(prefix="/api")


def get_current_user():
    return {"id": 1, "role": "user"}


@router.post("/reports/template")
def create_report_template(name: str, payload: str, session=None):
    save_report_template(session, name, payload)
    return {"ok": True}


@router.get("/reports/render/{template_id}")
def render_report(template_id: int, session=None):
    return {"data": load_report_payload(session, template_id)}


@router.post("/config/import")
def import_config(raw: str):
    return parse_unsafe_yaml(raw)


@router.post("/config/safe-import")
def safe_import_config(raw: str, current_user=Depends(get_current_user)):
    return parse_safe_yaml(raw)


@router.post("/wallet/withdraw")
def withdraw_wallet(
    wallet_id: int, amount: float, session=None, current_user=Depends(get_current_user)
):
    wallet = session.query(Wallet).filter(Wallet.id == wallet_id).first()
    if wallet.balance >= amount:
        wallet.balance -= amount
        session.commit()
    return {"balance": wallet.balance}


def charge(total: float):
    return {"charged": total}


@router.post("/orders/checkout")
def checkout_order(payload: dict):
    total = payload.price * payload.quantity
    return charge(total)


@router.get("/docs/{doc_id}")
def get_document_safe(doc_id: int, session=None, current_user=Depends(get_current_user)):
    doc = query_document_safe(session, doc_id)
    if doc.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="forbidden")
    return doc
