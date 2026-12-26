FROM python:3.14-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock
COPY . .
RUN APP_ENV=development python manage.py collectstatic --noinput && useradd --uid 10001 --create-home app
USER app
EXPOSE 10000
CMD ["python", "scripts/start.py"]
