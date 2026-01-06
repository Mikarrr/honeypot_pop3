# POP3 Honeypot Dockerfile
FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Copy application files
COPY pop3_server.py /app/
COPY database.py /app/
COPY classifier.py /app/
COPY requirements.txt /app/

# Install dependencies (currently none, but keeping for future)
RUN pip install --no-cache-dir -r requirements.txt

# Create data directory for SQLite database
RUN mkdir -p /app/data

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV TZ=Europe/Warsaw

# Expose POP3 port
EXPOSE 110

# Health check - check if server is responding
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import socket; s=socket.socket(); s.settimeout(2); s.connect(('localhost', 110)); s.close()" || exit 1

# Run the honeypot server
CMD ["python", "/app/pop3_server.py"]
