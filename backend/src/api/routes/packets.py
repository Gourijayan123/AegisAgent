
from fastapi import APIRouter

from src.monitor.capture import captured_packets, packet_lock

router = APIRouter(
    prefix="/packets",
    tags=["Packets"]
)


@router.get("/")
async def get_packets():
    with packet_lock:
        packets = list(captured_packets)

    return {
        "status": "success",
        "total_packets": len(packets),
        "packets": packets
    }
