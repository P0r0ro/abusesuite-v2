"""Outgoing mail: alerts, scan summaries, health reports, tests.

Every body is rendered from templates/email/* with autoescaping on, so CVE
text and vendor names can never inject markup. Mail goes to the in-stack
Postfix relay by default (see config.smtp_host).
"""

from __future__ import annotations

import logging
import traceback
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import List, Optional

import aiosmtplib
from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.config import settings

logger = logging.getLogger(__name__)

# Jinja2 template environment
from pathlib import Path

TEMPLATES_DIR = Path(__file__).resolve().parents[2] / "templates"
template_env = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(["html"]),
)


def _now() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")


def render(name: str, *, section: str, title: str = "", footer: str = "", **ctx) -> str:
    """Render templates/email/<name>.html inside the shared layout."""
    return template_env.get_template(f"email/{name}.html").render(
        section=section, title=title or section, footer=footer, timestamp=_now(), **ctx)


def _cve_view(cve) -> dict:
    """Plain dict for templates from a dict, NormalizedCVE or CVE row."""
    if isinstance(cve, dict):
        return cve
    get = lambda k: getattr(cve, k, None)  # noqa: E731
    return {
        "cve_id": get("cve_id"),
        "vendor": get("vendor_label") or get("vendor"),
        "product": get("product_label") or get("product"),
        "severity": get("severity"),
        "cvss_score": get("cvss_score"),
    }

MAX_RETRIES = 3
RETRY_DELAYS = [5, 15, 30]  # seconds


async def send_email(
    subject: str,
    html_body: str,
    recipients: Optional[List[str]] = None,
    text_body: Optional[str] = None,
) -> dict:
    """Send an email via SMTP with retry logic.

    Returns:
        {"status": "sent"} or {"status": "failed", "error": "..."}
    """
    if not recipients:
        recipients = settings.recipient_list
    if not recipients:
        logger.warning("No recipients configured for email")
        return {"status": "failed", "error": "No recipients configured"}

    if not settings.smtp_host or not (settings.smtp_from or settings.smtp_user):
        logger.warning("SMTP not configured")
        return {"status": "failed", "error": "SMTP not configured (SMTP_HOST / SMTP_FROM)"}

    from email.utils import formatdate, make_msgid
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = settings.smtp_from or settings.smtp_user
    msg["To"] = ", ".join(recipients)
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=(settings.smtp_from or "localhost").split("@")[-1].strip(">"))

    if text_body:
        msg.attach(MIMEText(text_body, "plain"))
    msg.attach(MIMEText(html_body, "html"))

    last_error = None
    for attempt in range(MAX_RETRIES):
        try:
            logger.info(
                f"SMTP attempt {attempt + 1}/{MAX_RETRIES}: "
                f"host={settings.smtp_host}:{settings.smtp_port}, "
                f"tls={settings.smtp_tls}, user={settings.smtp_user}"
            )

            # Use explicit connection to avoid EOF issues
            smtp_client = aiosmtplib.SMTP(
                hostname=settings.smtp_host,
                port=settings.smtp_port,
                use_tls=False,
                start_tls=settings.smtp_tls,
                timeout=30,
            )

            try:
                await smtp_client.connect()
                logger.debug("SMTP connected successfully")

                # aiosmtplib performs STARTTLS during connect() when start_tls=True.

                # The in-stack Postfix relay accepts mail from the compose
                # network without auth; external relays need credentials.
                if settings.smtp_user:
                    await smtp_client.login(settings.smtp_user, settings.smtp_password)

                await smtp_client.send_message(msg)
                logger.info(f"Email sent: '{subject}' to {recipients}")
                return {"status": "sent"}

            finally:
                try:
                    await smtp_client.quit()
                except Exception:
                    # Ignore errors on quit — connection may already be closed
                    pass

        except aiosmtplib.SMTPConnectError as e:
            last_error = f"SMTP connection failed: {e}"
            logger.error(
                f"SMTP connection error (attempt {attempt + 1}): {e}\n"
                f"Host: {settings.smtp_host}:{settings.smtp_port}\n"
                f"TLS: {settings.smtp_tls}"
            )
        except aiosmtplib.SMTPAuthenticationError as e:
            last_error = f"SMTP authentication failed: {e}"
            logger.error(f"SMTP auth error: {e}")
            return {"status": "failed", "error": last_error}  # Don't retry auth failures
        except aiosmtplib.SMTPResponseException as e:
            last_error = f"SMTP response error ({e.code}): {e.message}"
            logger.error(f"SMTP response error (attempt {attempt + 1}): code={e.code} msg={e.message}")
        except ConnectionResetError as e:
            last_error = f"Connection reset by server: {e}"
            logger.error(f"SMTP connection reset (attempt {attempt + 1}): {e}")
        except EOFError as e:
            last_error = f"Unexpected EOF from SMTP server: {e}"
            logger.error(
                f"SMTP EOF error (attempt {attempt + 1}): {e}\n"
                f"This usually means the server dropped the connection.\n"
                f"Check: 1) Port number ({settings.smtp_port}), "
                f"2) TLS setting ({settings.smtp_tls}), "
                f"3) Server supports STARTTLS on this port"
            )
        except Exception as e:
            last_error = f"Unexpected SMTP error: {type(e).__name__}: {e}"
            logger.error(
                f"SMTP unexpected error (attempt {attempt + 1}):\n"
                f"  Type: {type(e).__name__}\n"
                f"  Message: {e}\n"
                f"  Traceback: {traceback.format_exc()}"
            )

        # Wait before retry with exponential backoff
        if attempt < MAX_RETRIES - 1:
            import asyncio
            delay = RETRY_DELAYS[min(attempt, len(RETRY_DELAYS) - 1)]
            logger.info(f"SMTP retry in {delay}s...")
            await asyncio.sleep(delay)

    logger.error(f"SMTP failed after {MAX_RETRIES} attempts. Last error: {last_error}")
    return {"status": "failed", "error": last_error}


def cve_link(cve_id: str) -> str:
    base = (settings.public_base_url or "").rstrip("/")
    return f"{base}/cves/{cve_id}" if base else ""


async def send_cve_alert(cve_data: dict, rule_name: str = "", changes: list | None = None) -> dict:
    """One alert per matched CVE, to the analyst list. With ``changes`` it is
    an update alert for a CVE that was alerted before."""
    html = render("alert", section="CVE updated" if changes else "CVE alert", title=cve_data.get("cve_id", ""),
                  footer=f"Rule: {rule_name}" if rule_name else "",
                  cve=cve_data, rule_name=rule_name, changes=changes or [],
                  link=cve_link(cve_data.get("cve_id", "")))
    who = " ".join(x for x in (cve_data.get("vendor"), cve_data.get("product")) if x)
    # KEV entries often have no severity until NVD scores them: tag them [KEV]
    # alone rather than "[UNKNOWN] [KEV]".
    tags = [f"[{s.upper()}]" for s in [cve_data.get("severity")] if s] + (["[KEV]"] if cve_data.get("kev_flag") else [])
    subject = ("Updated: " if changes else "") + " ".join([*(tags or ["[UNKNOWN]"]), cve_data.get("cve_id", "")]) + (f" - {who}" if who else "")
    return await send_email(subject=subject[:200], html_body=html, recipients=settings.recipient_list)


async def send_health_report(report_data: dict) -> dict:
    html = render("health", section="Health report", report=report_data)
    return await send_email(
        subject=f"AbuseSuite health report - {datetime.utcnow():%Y-%m-%d}",
        html_body=html,
        recipients=settings.health_recipient_list,
    )


async def send_filter_test_email(
    rule_name: str,
    rule_id: int,
    pql: str,
    total_tested: int,
    match_count: int,
    elapsed: float,
    sample_cves: list = None,
) -> dict:
    """Rule test results by mail: proves the relay and the rule pipeline."""
    match_rate = round(match_count / total_tested * 100, 2) if total_tested else 0
    html = render("filter_test", section="Rule test", rule_name=rule_name, rule_id=rule_id,
                  pql=pql or "", total_tested=total_tested, match_count=match_count,
                  match_rate=match_rate, elapsed=elapsed,
                  cves=[_cve_view(c) for c in (sample_cves or [])])
    return await send_email(subject=f"Rule test: {rule_name} - {match_count} matches", html_body=html)


def _summary_row(c) -> dict:
    v = dict(_cve_view(c))
    if not isinstance(c, dict):
        v["kev_flag"] = getattr(c, "kev_flag", False)
    v["link"] = cve_link(v.get("cve_id") or "")
    return v


async def send_scan_summary(scan_result: dict, matched_cves: list = None, updated_cves: list = None,
                            switches: dict | None = None) -> dict:
    """Scan summary (MAIL_SCAN_SUMMARY). Scans with matched CVEs go to the
    analysts, empty scans only to SCAN_RECIPIENTS. With per-CVE alerts off
    (MAIL_CVE_ALERTS=false) it lists every match and is the notification.
    Returns {"status": "skipped"} when turned off for this scan."""
    s = {k: scan_result.get(k, 0) for k in
         ("total_fetched", "filtered", "new_alerted", "updated_alerted", "alerts_failed",
          "existing", "total_new_stored")}
    new, updated = list(matched_cves or []), list(updated_cves or [])
    hits = len(new) + len(updated)
    if switches is None:
        from app.services import mail_switches
        switches = await mail_switches.current()
    mode = switches["scan_summary"]
    if mode == "off" or (mode == "hits" and not hits):
        return {"status": "skipped"}

    per_cve = switches["cve_alerts"]
    if s["alerts_failed"]:
        status_text = f"{s['alerts_failed']} alert(s) failed to send."
    elif hits:
        status_text = "All alerts sent." if per_cve else f"{hits} CVE(s) matched your rules."
    elif s["total_fetched"]:
        status_text = "No new CVEs matched any rule."
    else:
        status_text = "No CVEs fetched."
    limit = 20 if per_cve else 500
    new_rows = [_summary_row(c) for c in new[:limit]]
    upd_rows = [_summary_row(c) for c in updated[:limit]]
    html = render("scan_summary", section="Scan summary", s=s, status_text=status_text,
                  cves=new_rows, updated=upd_rows, matched_new=len(new), matched_updated=len(updated),
                  limit=limit, per_cve=per_cve)
    kev = any(r.get("kev_flag") for r in new_rows + upd_rows)
    subject = (("[KEV] " if kev else "") + f"Scan: {hits} matched CVE{'s' if hits != 1 else ''}"
               + (f" ({len(updated)} updated)" if updated else "") + f", {s['total_fetched']} fetched")
    recipients = settings.recipient_list if hits else settings.scan_recipient_list
    return await send_email(subject=subject, html_body=html, recipients=recipients)


async def send_test_email() -> dict:
    """Verify the SMTP path."""
    html = render("message", section="SMTP test", heading="Mail delivery works",
                  paragraphs=["This test message was sent from AbuseSuite through "
                              f"{settings.smtp_host}:{settings.smtp_port}."])
    return await send_email(subject="AbuseSuite SMTP test", html_body=html,
                            text_body="AbuseSuite SMTP test: mail delivery works.")
