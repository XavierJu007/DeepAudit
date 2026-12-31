import pickle

import yaml

from app.models import Document, ReportTemplate


def parse_unsafe_yaml(raw: str):
    return yaml.load(raw, Loader=yaml.Loader)


def save_report_template(session, name: str, payload: str):
    session.add(ReportTemplate(name=name, payload=payload))
    session.commit()


def load_report_payload(session, template_id: int):
    row = session.query(ReportTemplate).filter(ReportTemplate.id == template_id).first()
    return pickle.loads(row.payload.encode("utf-8"))


def query_document_safe(session, doc_id: int):
    return session.query(Document).filter(Document.id == doc_id).first()
