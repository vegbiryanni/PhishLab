"""Celery application for asynchronous email analysis and maintenance tasks."""

from __future__ import annotations

from celery import Celery
from celery.signals import setup_logging

from app.core.config import settings


@setup_logging.connect
def _configure_logging(**_kwargs) -> None:  # pragma: no cover - logging bootstrap
    import logging

    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def _create_celery() -> Celery:
    app = Celery(
        "phishlab",
        broker=settings.redis_url,
        backend=settings.redis_url,
        include=["app.tasks"],
    )
    app.conf.update(
        task_default_queue="phishlab",
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        timezone="UTC",
        enable_utc=True,
        task_always_eager=settings.task_always_eager,
        task_eager_propagates=False,
        task_track_started=True,
        worker_prefetch_multiplier=1,
        task_acks_late=True,
        task_time_limit=300,
        task_soft_time_limit=270,
        broker_connection_retry_on_startup=True,
        result_expires=3600,
    )
    return app


celery_app = _create_celery()
