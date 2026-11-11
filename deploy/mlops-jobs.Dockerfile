# MLOps batch image — continuous-training + drift-monitoring CronJobs
# (deploy/kubernetes/mlops-cronjobs.yaml). Carries the ml + mlops lanes and
# their Python deps; Postgres access via DATABASE_URL (Kubernetes secret),
# lakehouse on a persistent volume, MLflow tracking URI via env.
#
#   docker build -f deploy/mlops-jobs.Dockerfile -t ghcr.io/munisp/fraudfusion/mlops-jobs:latest .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /opt/fraudfusion

# CPU-only torch keeps the image small; the training lane has no GPU
# dependency (ml/train/continuous.py runs champion/challenger on CPU).
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu

COPY ml/requirements.txt /tmp/ml-requirements.txt
RUN pip install --no-cache-dir -r /tmp/ml-requirements.txt \
    && pip install --no-cache-dir "psycopg[binary]>=3.1"

COPY ml /opt/fraudfusion/ml
COPY mlops /opt/fraudfusion/mlops
COPY database /opt/fraudfusion/database

# CronJob commands invoke mlops/cron/retrain.sh and mlops/cron/drift_check.sh.
RUN chmod +x /opt/fraudfusion/mlops/cron/*.sh
