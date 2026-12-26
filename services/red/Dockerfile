# syntax=docker/dockerfile:1
FROM python:3.13-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

# shared contract package (frozen cross-course schemas)
COPY shared /shared
RUN pip install -e /shared

COPY services/red/requirements.txt ./requirements.txt
RUN pip install -r requirements.txt

# OPTIONAL: enable real DOM-based XSS confirmation (large download, ~400MB).
# The verifier falls back to a deterministic reflection proof when absent,
# so this is not required for the platform to work.
# RUN python -m playwright install --with-deps chromium

COPY services/red/app ./app
COPY data/fixtures /app/fixtures

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
