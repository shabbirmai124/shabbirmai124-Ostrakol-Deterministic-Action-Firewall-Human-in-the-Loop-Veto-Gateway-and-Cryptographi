FROM python:3.14.11-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN python -m pip install --no-cache-dir --disable-pip-version-check sqlglot==30.41.0
COPY --chown=10001:10001 python/ostrakol_inspector/ostrakol_inspector ./ostrakol_inspector
USER 10001:10001
EXPOSE 4330
CMD ["python", "-m", "ostrakol_inspector.service"]
