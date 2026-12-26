from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.endpoints import (
    analysis,
    audit,
    auth,
    campaigns,
    dashboard,
    indicators,
    intelligence,
    investigations,
    reports,
    search,
    system,
    users,
)
from app.api.v1.endpoints import (
    settings as settings_endpoints,
)

api_router = APIRouter()
api_router.include_router(system.router)
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(dashboard.router)
api_router.include_router(analysis.router)
api_router.include_router(investigations.router)
api_router.include_router(investigations.notes_router)
api_router.include_router(indicators.router)
api_router.include_router(intelligence.router)
api_router.include_router(campaigns.router)
api_router.include_router(reports.router)
api_router.include_router(audit.router)
api_router.include_router(settings_endpoints.router)
api_router.include_router(search.router)
