from __future__ import annotations
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.app.db.database import get_db
from backend.app.db import crud
from backend.app.schemas.stats import StatsResponse

router = APIRouter(tags=["Statistics"])


@router.get(
    "/stats",
    response_model=StatsResponse,
    summary="Get Real Aggregate Scan Statistics"
)
def get_dashboard_stats(db: Session = Depends(get_db)) -> StatsResponse:
    stats_data = crud.get_aggregate_statistics(db)
    return StatsResponse(**stats_data)
