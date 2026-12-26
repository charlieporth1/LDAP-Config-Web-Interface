FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py ./
COPY backend ./backend
COPY static ./static
COPY config.example.json ./config.example.json

RUN mkdir -p /app/data/certs
ENV LDAP_UI_DATA_DIR=/app/data \
    LDAP_UI_CONFIG=/app/config.json \
    PYTHONUNBUFFERED=1

EXPOSE 8443
CMD ["gunicorn", "-b", "0.0.0.0:8443", "-w", "2", "--timeout", "60", "app:app"]
