# syntax=docker/dockerfile:1
ARG PYTHON_BASE_IMAGE=python:3.12-slim-bookworm
FROM ${PYTHON_BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY proxy.py /app/proxy.py
RUN chmod 0555 /app/proxy.py

EXPOSE 2375
CMD ["python3", "-I", "/app/proxy.py"]
