from celery import shared_task

from .services import create_checkpoint


@shared_task
def checkpoint():
    c = create_checkpoint()
    return c.id if c else None
