FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ORCA_ENABLE_LOCAL_LOGIN=0

RUN addgroup --system orca && adduser --system --ingroup orca orca
WORKDIR /srv/orca

RUN pip install --no-cache-dir \
    "fastapi>=0.115" \
    "uvicorn[standard]>=0.30" \
    "pydantic>=2.9" \
    "PyJWT>=2.9,<3" \
    "psycopg[binary]>=3.2" \
    "defusedxml>=0.7.1"

COPY --chown=orca:orca backend/ backend/
COPY --chown=orca:orca app/ app/
COPY --chown=orca:orca console/ console/
COPY --chown=orca:orca db/ db/

USER orca
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"

CMD ["uvicorn", "backend.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
