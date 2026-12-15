FROM node:22-alpine AS frontend-builder
WORKDIR /ui
COPY frontend-react/package*.json ./
RUN npm ci
COPY frontend-react/ ./
RUN npm run build

FROM rust:1.85-bookworm AS rust-builder
WORKDIR /build
COPY migrations ./migrations
COPY backend-rust ./backend-rust
WORKDIR /build/backend-rust
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=rust-builder /build/backend-rust/target/release/cybertrace-core /usr/local/bin/cybertrace-core
COPY --from=frontend-builder /ui/dist /app/frontend-react/dist
COPY analytics-python /app/analytics-python
ENV CYBERTRACE_FRONTEND_DIST=/app/frontend-react/dist
ENV CYBERTRACE_ANALYTICS_DIR=/app/analytics-python
EXPOSE 8080
CMD ["cybertrace-core"]
