FROM python:3.11-slim-bullseye

WORKDIR /app
RUN apt-get update && apt-get install -y curl
ADD requirements.txt /app/requirements.txt
RUN pip install -r requirements.txt
ADD . /app

ENV NOTES_DB_PATH=/tmp/notes.db
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
