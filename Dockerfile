FROM python:3.12-slim

WORKDIR /app
COPY . .
RUN pip install --no-cache-dir psycopg[binary] pywebpush

ENV WQMSS_HOST=0.0.0.0
ENV PYTHONUNBUFFERED=1

EXPOSE 8080
CMD ["python", "server.py"]
