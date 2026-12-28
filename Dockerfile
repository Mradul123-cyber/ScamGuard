FROM python:3.12-slim

# Install system dependencies: Tesseract OCR + OpenCV runtime libs
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    tesseract-ocr-eng \
    libgl1 \
    libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Non-root user for security
RUN useradd -m scamguard && chown -R scamguard /app
USER scamguard

EXPOSE 8080

CMD ["python", "main.py"]
