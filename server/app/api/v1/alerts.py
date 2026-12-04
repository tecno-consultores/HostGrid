"""Signed outbound security alert webhook endpoints (/api/v1/alerts)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response, status

from app.api.deps import AppSettings, DbSession, UserActor
from app.schemas.common import PaginatedResponse
from app.schemas.ops import (
    AlertDeliveryResponse,
    AlertWebhookCreateRequest,
    AlertWebhookResponse,
    AlertWebhookUpdateRequest,
)
from app.services.alerts_service import (
    create_alert_webhook,
    delete_alert_webhook,
    list_alert_deliveries,
    list_alert_webhooks,
    send_test_webhook,
    update_alert_webhook,
)

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("/webhooks", response_model=PaginatedResponse[AlertWebhookResponse])
async def get_webhooks(
    actor: UserActor,
    session: DbSession,
    settings: AppSettings,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedResponse[AlertWebhookResponse]:
    """List configured HMAC-SHA256 outbound alert webhooks (operator/admin)."""
    return await list_alert_webhooks(
        session, actor=actor, settings=settings, limit=limit, offset=offset
    )


@router.post(
    "/webhooks",
    response_model=AlertWebhookResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_webhook(
    payload: AlertWebhookCreateRequest,
    actor: UserActor,
    session: DbSession,
    settings: AppSettings,
) -> AlertWebhookResponse:
    """Register a Vault-encrypted signed outbound webhook (admin only)."""
    return await create_alert_webhook(
        session,
        actor=actor,
        settings=settings,
        payload=payload,
    )


@router.patch("/webhooks/{webhook_id}", response_model=AlertWebhookResponse)
async def modify_webhook(
    webhook_id: UUID,
    payload: AlertWebhookUpdateRequest,
    actor: UserActor,
    session: DbSession,
    settings: AppSettings,
) -> AlertWebhookResponse:
    """Partially update a signed alert webhook subscription (admin only)."""
    return await update_alert_webhook(
        session,
        actor=actor,
        settings=settings,
        webhook_id=webhook_id,
        payload=payload,
    )


@router.delete("/webhooks/{webhook_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_webhook(
    webhook_id: UUID,
    actor: UserActor,
    session: DbSession,
) -> Response:
    """Remove an alert webhook subscription (admin only)."""
    await delete_alert_webhook(session, actor=actor, webhook_id=webhook_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/webhooks/{webhook_id}/test", response_model=AlertDeliveryResponse)
async def trigger_test_webhook(
    webhook_id: UUID,
    request: Request,
    actor: UserActor,
    session: DbSession,
    settings: AppSettings,
) -> AlertDeliveryResponse:
    """Dispatch a signed ops.test delivery to a specific webhook (admin only)."""
    return await send_test_webhook(
        session,
        actor=actor,
        settings=settings,
        webhook_id=webhook_id,
        transport=getattr(request.app.state, "webhook_transport", None),
        metrics=getattr(request.app.state, "metrics", None),
    )


@router.get("/deliveries", response_model=PaginatedResponse[AlertDeliveryResponse])
async def get_deliveries(
    actor: UserActor,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedResponse[AlertDeliveryResponse]:
    """List recent signed webhook delivery receipts (operator/admin)."""
    return await list_alert_deliveries(session, actor=actor, limit=limit, offset=offset)
