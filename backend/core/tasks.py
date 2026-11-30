from celery import shared_task
from django.core.mail import send_mail
from django.db.models import Q
from django.utils import timezone


@shared_task(autoretry_for=(Exception,), retry_backoff=True, max_retries=5)
def send_email(to: str, subject: str, body: str):
    send_mail(subject, body + "\n\n-- DenPass security\nDenPass will never ask for your master password.", None, [to])


@shared_task
def purge_expired():
    from accounts.models import AuthSession, EmailToken
    from sharing.models import LinkShare

    now = timezone.now()
    EmailToken.objects.filter(Q(expires_at__lt=now) | Q(used_at__isnull=False)).delete()
    LinkShare.objects.filter(Q(expires_at__lt=now) | Q(revoked_at__isnull=False)).delete()
    AuthSession.objects.filter(revoked_at__isnull=True).filter(
        Q(refresh_expires__lt=now) | Q(absolute_expires__lt=now)
    ).update(revoked_at=now, revoke_reason="expired")
