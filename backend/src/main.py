
import logging
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.core.config import settings
from src.core.logging_config import setup_logging

from src.api.routes.alerts import router as alerts_router
from src.api.routes.packets import router as packets_router

from src.monitor.capture import start_monitoring


# Initialize logging
setup_logging()

logger = logging.getLogger(__name__)


# Network interface
NETWORK_INTERFACE = r"\Device\NPF_{24990DAD-7A53-4345-AF6A-87DF93812432}"


# Background monitoring thread
monitor_thread = None


# Application lifecycle
@asynccontextmanager
async def lifespan(app: FastAPI):
    global monitor_thread

    logger.info("%s is starting...", settings.APP_NAME)

    monitor_thread = threading.Thread(
        target=start_monitoring,
        kwargs={
            "interface": NETWORK_INTERFACE,
            "packet_count": 0,
            "timeout": None,
        },
        daemon=True,
    )

    monitor_thread.start()

    yield

    logger.info("%s is shutting down...", settings.APP_NAME)


# Initialize FastAPI
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="AI-powered Network Intrusion Detection and Response System",
    lifespan=lifespan,
)


# Enable CORS for React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Register API routes
app.include_router(alerts_router)
app.include_router(packets_router)


# Health check
@app.get("/health", tags=["Health"])
async def health_check():
    return {
        "status": "healthy",
        "application": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
    }
