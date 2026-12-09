import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import Base, engine, SessionLocal, get_db
from app.api.routes import router as api_router, health_check
from app.services.seed_service import seed_initial_data
from app.services.ingestion_service import IngestionService
from app.services.ws_manager import ws_manager

IST_TZ = timezone(timedelta(hours=5, minutes=30))


async def _background_collector_loop():
    while True:
        await asyncio.sleep(3)
        db = SessionLocal()
        try:
            res = IngestionService.poll_all_collectors(db, is_demo=False)
            if res.get("events_inserted", 0) > 0 or res.get("alerts_created", 0) > 0:
                await ws_manager.broadcast_async(
                    {
                        "type": "telemetry_update",
                        "events_inserted": res.get("events_inserted", 0),
                        "alerts_created": res.get("alerts_created", 0),
                        "ml_alerts_created": res.get("ml_alerts_created", 0),
                        "timestamp_ist": datetime.now(IST_TZ).strftime("%Y-%m-%d %I:%M:%S %p IST"),
                    }
                )
        except Exception:
            pass
        finally:
            db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    ws_manager.set_loop(asyncio.get_running_loop())
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()
    poller_task = asyncio.create_task(_background_collector_loop())
    try:
        yield
    finally:
        poller_task.cancel()


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix=settings.API_V1_STR)


@app.get("/api/health")
def root_api_health(db: Session = Depends(get_db)):
    return health_check(db)
