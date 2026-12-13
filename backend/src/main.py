
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from src.core.config import settings
from src.core.logging_config import setup_logging


# Initialize logging
setup_logging()

logger = logging.getLogger(__name__)


# Application lifecycle
@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("%s is starting...", settings.APP_NAME)

    yield

    logger.info("%s is shutting down...", settings.APP_NAME)


# Initialize FastAPI
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="AI-powered Network Intrusion Detection and Response System",
    lifespan=lifespan,
)


# Health check endpoint
@app.get("/health", tags=["Health"])
async def health_check():
    logger.info("Health check requested")

    return {
        "status": "healthy",
        "application": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
    }
