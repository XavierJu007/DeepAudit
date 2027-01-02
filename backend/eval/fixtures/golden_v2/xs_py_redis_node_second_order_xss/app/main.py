from fastapi import FastAPI
from pydantic import BaseModel

from app.redis_client import redis_client
from app.services.banner_cache import save_banner_html

app = FastAPI()


class BannerUpdateRequest(BaseModel):
    html: str


@app.post("/api/banners/featured")
def update_featured_banner(payload: BannerUpdateRequest) -> dict[str, str]:
    save_banner_html(payload.html)
    redis_client.set("banner:featured_html", payload.html)
    return {"status": "stored"}
