from app.api.routes import router
from fastapi import FastAPI

app = FastAPI(title="Demo FastAPI App")
app.include_router(router)
