FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OMEGA_HUB_DB=/var/lib/omega-hub/omega_hub.db

WORKDIR /srv/omega-hub
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY vault ./vault
RUN useradd --create-home --uid 10001 omega && mkdir -p /var/lib/omega-hub && chown -R omega:omega /srv/omega-hub /var/lib/omega-hub
USER omega

EXPOSE 8000
CMD ["uvicorn", "app.web:app", "--host", "0.0.0.0", "--port", "8000"]
