from app.redis_client import redis_client

FEATURED_BANNER_KEY = "banner:featured_html"


def save_banner_html(banner_html: str) -> None:
    redis_client.set(FEATURED_BANNER_KEY, banner_html)
