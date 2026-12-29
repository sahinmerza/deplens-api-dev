from fastapi import FastAPI
from app.api.health import router as health_router

app = FastAPI(
    title="DepLens API",
    description=(
        "Python dependency intelligence and "
        "vulnerability prioritization platform."
    ),
    version="0.1.0"
)

app.include_router(health_router)