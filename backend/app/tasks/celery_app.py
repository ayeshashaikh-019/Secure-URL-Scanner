from celery import Celery
from celery.schedules import crontab
from app.core.config import settings

celery_app = Celery("secure_url_scanner", broker=settings.redis_url, backend=settings.redis_url,
                    include=["app.tasks.scan_tasks", "app.tasks.maintenance_tasks"])
celery_app.conf.update(
    task_serializer="json", result_serializer="json", accept_content=["json"],
    task_track_started=True, task_time_limit=settings.scan_timeout_seconds + 35,
    task_soft_time_limit=settings.scan_timeout_seconds + 25,
    worker_prefetch_multiplier=1, task_acks_late=True,
    broker_connection_retry_on_startup=True,
    beat_schedule={
        "cleanup-expired-scan-data-daily": {
            "task": "app.tasks.maintenance_tasks.cleanup_expired_data",
            "schedule": crontab(hour=3, minute=10),
        }
    },
    timezone="UTC",
)
