# Backup service Dockerfile

FROM alpine:3.18

# Install required packages
RUN apk add --no-cache \
    postgresql-client \
    aws-cli \
    bash \
    curl \
    gzip \
    tar \
    coreutils \
    dcron \
    && rm -rf /var/cache/apk/*

# Create backup user
RUN addgroup -g 1000 backup && \
    adduser -D -s /bin/bash -u 1000 -G backup backup

# Create directories
RUN mkdir -p /backups /scripts /logs && \
    chown -R backup:backup /backups /scripts /logs

# Copy backup scripts
COPY scripts/ /scripts/
RUN chmod +x /scripts/*.sh && \
    chown -R backup:backup /scripts

# Copy crontab
COPY crontab /etc/crontabs/backup

# Switch to backup user
USER backup

# Set working directory
WORKDIR /backups

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD /scripts/healthcheck.sh

# Default command
CMD ["/scripts/entrypoint.sh"]