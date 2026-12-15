FROM python:3.12-slim
WORKDIR /app
COPY . /app
ENV PYTHONPATH=/app
EXPOSE 8090
CMD ["python3", "-m", "cybertrace_analytics.server"]
