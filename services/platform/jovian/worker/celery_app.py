"""Celery application and tasks. Start with: celery -A jovian.worker.celery_app worker"""
import logging

from celery import Celery

from jovian.config import get_settings

settings = get_settings()

celery_app = Celery("jovian", broker=settings.redis_url)
celery_app.conf.update(
    task_always_eager=settings.celery_eager,
    task_eager_propagates=True,
    task_acks_late=True,  # a crashed worker's scan is redelivered...
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,  # ...and long scans don't hog the queue
    task_ignore_result=True,
    broker_connection_retry_on_startup=True,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


@celery_app.task(name="jovian.run_scan")
def run_scan(scan_id: str) -> None:
    from jovian.scans.runner import execute_scan

    execute_scan(scan_id)
