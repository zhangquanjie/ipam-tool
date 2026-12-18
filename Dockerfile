FROM python:3.12-slim
RUN apt-get update && apt-get install -y postgresql-client libnfs14 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8000
# 单 worker + 多线程，避免后台自动扫描任务被多个 gunicorn worker 重复执行。
CMD ["gunicorn", "-w", "1", "--threads", "4", "-b", "0.0.0.0:8000", "app:app"]
