"""Health report Celery tasks."""

from __future__ import annotations

import asyncio
import logging

from app.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)


def _run_async(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


@celery_app.task(
    bind=True,
    name="app.tasks.health_tasks.generate_and_send_health_report",
    max_retries=2,
    default_retry_delay=300,
)
def generate_and_send_health_report(self):
    """Generate and send the daily health report."""
    logger.info("📊 Generating daily health report...")

    async def _generate():
        from app.database import async_session
        from app.services.health_service import generate_daily_report
        from app.services.smtp_service import send_health_report
        from app.models.health_report import HealthReport
        from datetime import datetime

        async with async_session() as session:
            try:
                report_data = await generate_daily_report(session)
                from app.services import mail_switches
                if not (await mail_switches.current(session))["health_report"]:
                    await session.commit()
                    logger.info("Health report generated; e-mail turned off (MAIL_HEALTH_REPORT)")
                    return report_data
                email_result = await send_health_report(report_data)

                # Update report with sent status
                from sqlalchemy import update as sql_update
                if report_data.get("id"):
                    await session.execute(
                        sql_update(HealthReport)
                        .where(HealthReport.id == report_data["id"])
                        .values(
                            sent=email_result.get("status") == "sent",
                            sent_at=datetime.utcnow(),
                        )
                    )

                await session.commit()

                logger.info(f"Health report generated and {'sent' if email_result.get('status') == 'sent' else 'failed to send'}")
                return report_data
            except Exception as e:
                logger.error(f"Health report generation failed: {e}", exc_info=True)
                await session.rollback()
                raise

    try:
        result = _run_async(_generate())
        return result
    except Exception as exc:
        logger.error(f"Health report task failed: {exc}")
        raise self.retry(exc=exc)


@celery_app.task(
    name="app.tasks.health_tasks.kuma_worker_heartbeat",
    ignore_result=True,
)
def kuma_worker_heartbeat():
    """Scheduled by beat, executed by a worker: stamps Redis (read by
    /api/health/deep) and pushes to Uptime Kuma, proving both are alive."""
    import os
    import time
    import urllib.request

    import redis as redis_lib
    from app.config import settings
    from app.services.deep_health import BEAT_KEY
    try:
        redis_lib.from_url(settings.redis_url, socket_timeout=5).set(BEAT_KEY, time.time(), ex=3600)
    except Exception as e:  # noqa: BLE001
        logger.warning(f"beat stamp failed: {e}")

    url = os.environ.get("KUMA_PUSH_URL", "")
    if not url:
        return "no KUMA_PUSH_URL configured"
    try:
        urllib.request.urlopen(url, timeout=10)
        return "heartbeat sent"
    except Exception as e:
        logger.warning(f"Kuma heartbeat failed: {e}")
        return f"heartbeat failed: {e}"


@celery_app.task(
    name="app.tasks.health_tasks.mail_canary",
    ignore_result=True,
)
def mail_canary():
    """Send a small test e-mail through the configured relay (Postfix) and
    report to an Uptime Kuma push monitor: up only when the relay accepted it
    (SMTP 250), down with the error otherwise. Proves the whole alert path
    (worker -> Postfix -> relay) works, not just that port 25 is open."""
    import urllib.parse
    import urllib.request
    from datetime import datetime

    from app.config import settings
    from app.services.smtp_service import render, send_email

    from app.services import mail_switches
    from app.tasks.cve_tasks import _make_task_session

    async def _switches():
        # Worker tasks run on a new event loop: use a short-lived engine.
        eng, make = _make_task_session()
        try:
            async with make() as s:
                return await mail_switches.current(s)
        finally:
            await eng.dispose()

    if not _run_async(_switches())["canary"]:
        return "canary turned off (Mail settings)"
    recipient = settings.mail_canary_recipient or next(iter(settings.health_recipient_list), "")
    if not recipient:
        return "no canary recipient configured"
    stamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    result = _run_async(send_email(
        subject=f"[AbuseSuite] Mail path check {stamp}",
        html_body=render("message", section="Mail check", heading="Mail path check",
                         paragraphs=["Automated daily check: the AbuseSuite alert mail path is working. "
                                     "No action needed."]),
        text_body=f"Automated daily check: the AbuseSuite alert mail path is working ({stamp}).",
        recipients=[recipient],
    ))
    ok = result.get("status") == "sent"
    if settings.kuma_mail_push_url:
        q = urllib.parse.urlencode({"status": "up" if ok else "down",
                                    "msg": "accepted" if ok else (result.get("error") or "failed")[:120]})
        sep = "&" if "?" in settings.kuma_mail_push_url else "?"
        try:
            urllib.request.urlopen(f"{settings.kuma_mail_push_url}{sep}{q}", timeout=10)
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Kuma mail push failed: {exc}")
    return "ok" if ok else f"failed: {result.get('error')}"
