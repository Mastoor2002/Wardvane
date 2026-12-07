# Wardvane API.  Defaults to replay mode (recorded model output, no API key);
# set LLM_PROVIDER=gemini or local plus the matching settings to triage live.
FROM python:3.12-slim

WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY eval ./eval
COPY scripts ./scripts
# Files copied from a checkout with restrictive modes (600) would be unreadable by the app user.
RUN chmod -R a+rX /srv

RUN useradd --create-home wardvane && mkdir -p /data && chown wardvane /data
USER wardvane

ENV LLM_PROVIDER=replay
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
