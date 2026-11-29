FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN pip install --no-cache-dir fastapi uvicorn
COPY cloudsentinel/ ./cloudsentinel/
COPY snapshots/ ./snapshots/
EXPOSE 8000
CMD ["uvicorn", "cloudsentinel.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
