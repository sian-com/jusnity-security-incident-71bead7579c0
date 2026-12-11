FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN groupadd -r -g 10101 appuser && useradd -r -u 10101 -g appuser -s /usr/sbin/nologin appuser
COPY --chown=root:root main.py .

USER 10101:10101
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
