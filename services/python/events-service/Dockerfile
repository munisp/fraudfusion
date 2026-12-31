# events-service — Events & Commerce Integrity vertical (FastAPI, :8950).
# Rounds 38-43: ticketing, gate reconciliation, vendor payments, hospitality,
# escrow, product auth, whistleblowing, evidence bundles, payroll registry,
# operator/policy verification, procurement, titles/collateral, aid
# distribution, credentials, cross-vertical network, registry adapters,
# scheme early warning. PostgreSQL only — fails fast without DATABASE_URL.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8950

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY app /app/app

RUN groupadd --system app && useradd --system --gid app app
USER app:app

EXPOSE 8950
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import os,urllib.request;urllib.request.urlopen('http://localhost:'+os.environ.get('PORT','8950')+'/health')" || exit 1

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8950"]
