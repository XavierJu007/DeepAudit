FROM python:3.12-slim

WORKDIR /app

RUN useradd --create-home --shell /bin/sh sidecar

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

USER sidecar

EXPOSE 9000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "9000"]
