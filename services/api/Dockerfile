# syntax=docker/dockerfile:1.7
# One image runs api, worker and beat (different commands in compose.yaml).

FROM python:3.12.8-slim-bookworm AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_DEFAULT_TIMEOUT=120
RUN python -m venv /venv
COPY requirements.txt .
# Cache mount: wheels already downloaded survive an interrupted build (slow links).
# All deps ship manylinux wheels: no compiler.
RUN --mount=type=cache,target=/root/.cache/pip /venv/bin/pip install -r requirements.txt

FROM python:3.12.8-slim-bookworm
ENV PATH=/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --home-dir /app --shell /usr/sbin/nologin app \
 && mkdir -p /data /rules /app/beat && chown app:app /data /rules /app/beat
COPY --from=build /venv /venv
WORKDIR /app
COPY --chown=app:app alembic.ini entrypoint.sh ./
COPY --chown=app:app app ./app
COPY --chown=app:app migrations ./migrations
COPY --chown=app:app templates ./templates
# Default rules, copied into the /rules volume on first start.
COPY --chown=app:app abusecve_filters.yaml ./defaults/abusecve_filters.yaml
RUN chmod +x entrypoint.sh
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health',timeout=4).status==200 else 1)"
ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["api"]
