FROM python:3.11-slim

# Python's ssl module is only used for the classical handshake; PQC detection uses a
# hand-built ClientHello, so the container's OpenSSL version does not matter.
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY *.py ./
COPY domains.txt ./

# Run as an unprivileged user
RUN useradd --create-home --uid 10001 appuser
USER appuser

ENV PORT=8000
EXPOSE 8000
CMD ["sh", "-c", "uvicorn app:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers"]
