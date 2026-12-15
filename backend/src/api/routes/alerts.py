
from fastapi import APIRouter

from src.monitor.capture import detected_alerts


router = APIRouter(
    prefix="/alerts",
    tags=["Alerts"]
)


@router.get("/")
async def get_alerts():
    return {
        "status": "success",
        "total_alerts": len(detected_alerts),
        "alerts": detected_alerts
    }
