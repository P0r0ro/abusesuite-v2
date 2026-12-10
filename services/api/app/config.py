"""AbuseCVE – Application configuration via Pydantic Settings."""

from __future__ import annotations

from pydantic_settings import BaseSettings
from pydantic import Field, model_validator
from typing import List, Literal


class Settings(BaseSettings):
    # ── Database ──────────────────────────────────────
    database_url: str = Field(
        default="postgresql+asyncpg://abusecve:abusecve_dev_password@postgres:5432/abusecve"
    )
    database_url_sync: str = Field(default="")

    # ── Redis ─────────────────────────────────────────
    # Separate logical DBs: 0 = Celery broker/results, 1 = sessions/toggles,
    # 2 = ingestion pool and pipeline state.
    redis_url: str = Field(default="redis://redis:6379/0")
    session_redis_url: str = Field(default="")
    pool_redis_url: str = Field(default="")

    # ── Web security ──────────────────────────────────
    # "https" (default) or "http" for a LAN name without a certificate (e.g. mDNS
    # an mDNS .local name). Browsers drop Secure cookies over plain HTTP, so http
    # mode turns cookie_secure off.
    edge_mode: str = Field(default="https")
    cookie_secure: bool = Field(default=True)
    allowed_origins: str = Field(default="", description="Comma-separated extra CORS origins")
    admin_initial_password: str = Field(default="", description="Sets the admin password on first boot")

    # Used for links in e-mails, e.g. https://abusesuite.corp.local
    public_base_url: str = Field(default="")

    # Private ranges webhooks/CRM integrations may reach (company LAN).
    webhook_allowed_networks: str = Field(default="10.0.0.0/8,192.168.0.0/16")

    # ── Shared data volume (api + worker) ─────────────
    data_dir: str = Field(default="/data", description="Uploads and local CVE mirrors live here")

    # ── NVD API ───────────────────────────────────────
    nvd_api_key: str = Field(default="")

    # ── SMTP ──────────────────────────────────────────
    # Default: the in-stack Postfix relay (infra/postfix), no auth, no TLS
    # on the internal network. Point at another relay with credentials if needed.
    smtp_host: str = Field(default="postfix")
    smtp_port: int = Field(default=25)
    smtp_user: str = Field(default="")
    smtp_password: str = Field(default="")
    smtp_from: str = Field(default="")
    smtp_tls: bool = Field(default=False)
    alert_recipients: str = Field(default="")

    # ── Per-type email routing ─────────────────────────
    # Each defaults to ALERT_RECIPIENTS if not set.
    # HEALTH_RECIPIENTS: who receives daily health check emails (admin/ops team)
    # SCAN_RECIPIENTS: who receives scan summary emails with 0 alerts (admin/debug)
    # WEBHOOK_EMAIL: email address used for CRM/webhook integration notifications
    health_recipients: str = Field(default="")
    scan_recipients: str = Field(default="")
    feedback_recipients: str = Field(default="")
    webhook_email: str = Field(default="")

    # Uptime Kuma push URL hit by the daily mail canary after Postfix accepts it.
    kuma_mail_push_url: str = Field(default="")
    mail_canary_recipient: str = Field(default="", description="Defaults to the first health recipient")

    # ── Which e-mails are sent ─────────────────────────
    # MAIL_CVE_ALERTS: one e-mail per matched CVE. When off, the scan summary
    #   lists every matched CVE and is the notification.
    # MAIL_SCAN_SUMMARY: always | hits (only scans with matched CVEs) | off
    mail_cve_alerts: bool = Field(default=True)
    mail_scan_summary: Literal["always", "hits", "off"] = Field(default="always")
    mail_health_report: bool = Field(default=True)
    mail_feedback: bool = Field(default=True)
    mail_canary: bool = Field(default=True)

    # ── Scheduler ─────────────────────────────────────
    scan_interval_minutes: int = Field(default=120)
    health_report_hour: int = Field(default=23)
    health_report_minute: int = Field(default=59)
    # Host port nginx serves Uptime Kuma on (for the admin "Monitoring" link)
    kuma_port: int = Field(default=3443)

    # ── AI (Knowledge Article generation) ────────────
    mistral_api_key: str = Field(default="")
    gemini_api_key: str = Field(default="")

    # ── AI (LLM vendor/product extraction) ─────────
    groq_api_key: str = Field(default="")

    # ── App ───────────────────────────────────────────
    secret_key: str = Field(default="change_me")
    app_env: str = Field(default="development")
    log_level: str = Field(default="INFO")
    rules_file_path: str = Field(default="", description="Path to filter rules YAML (auto-detected if empty)")

    @model_validator(mode="after")
    def _edge_mode(self) -> "Settings":
        self.edge_mode = (self.edge_mode or "https").strip().lower()
        if self.edge_mode not in ("https", "http"):
            raise ValueError("EDGE_MODE must be 'https' or 'http'")
        if self.edge_mode == "http":
            self.cookie_secure = False
        return self

    def _redis_db(self, url: str, db: int) -> str:
        if url:
            return url
        base = self.redis_url.rsplit("/", 1)[0] if self.redis_url.rstrip("/").split("/")[-1].isdigit() else self.redis_url.rstrip("/")
        return f"{base}/{db}"

    @property
    def sessions_url(self) -> str:
        return self._redis_db(self.session_redis_url, 1)

    @property
    def pool_url(self) -> str:
        return self._redis_db(self.pool_redis_url, 2)

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() in ("production", "prod")

    def validate_for_production(self) -> list[str]:
        """Settings that must not keep their development defaults in production."""
        problems = []
        if self.secret_key in ("", "change_me", "changeme") or len(self.secret_key) < 32:
            problems.append("SECRET_KEY must be set to a random value of at least 32 characters")
        if "abusecve_dev_password" in self.database_url:
            problems.append("DATABASE_URL still uses the development password")
        return problems

    @property
    def sync_database_url(self) -> str:
        if self.database_url_sync:
            return self.database_url_sync
        return self.database_url.replace("+asyncpg", "")

    @property
    def recipient_list(self) -> List[str]:
        """Default alert recipients (analysts) — used for CVE alert emails."""
        if not self.alert_recipients:
            return []
        return [r.strip() for r in self.alert_recipients.split(",") if r.strip()]

    @property
    def health_recipient_list(self) -> List[str]:
        """Recipients for health check emails. Falls back to alert_recipients."""
        if self.health_recipients:
            return [r.strip() for r in self.health_recipients.split(",") if r.strip()]
        return self.recipient_list

    @property
    def scan_recipient_list(self) -> List[str]:
        """Recipients for scan summary emails (0-alert scans). Falls back to alert_recipients."""
        if self.scan_recipients:
            return [r.strip() for r in self.scan_recipients.split(",") if r.strip()]
        return self.recipient_list

    @property
    def feedback_recipient_list(self) -> List[str]:
        """Recipients for bug/suggestion feedback. Falls back to alert_recipients."""
        if self.feedback_recipients:
            return [r.strip() for r in self.feedback_recipients.split(",") if r.strip()]
        return self.recipient_list

    @property
    def webhook_email_address(self) -> str:
        """Email for CRM/webhook integration. Falls back to smtp_from or smtp_user."""
        return self.webhook_email or self.smtp_from or self.smtp_user

    class Config:
        env_file = ".env"
        case_sensitive = False


settings = Settings()
