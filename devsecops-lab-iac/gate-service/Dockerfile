FROM python:3.12-slim
WORKDIR /app
COPY app.py /app/app.py
RUN mkdir -p /var/log/gate2
ENV GATE2_PORT=8080 \
    GATE2_AUDIT_LOG=/var/log/gate2/audit.log
EXPOSE 8080
CMD ["python", "/app/app.py"]
