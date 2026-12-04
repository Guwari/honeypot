FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt && \
    useradd -r -u 1000 honeypot && \
    mkdir -p /app/data && \
    chown -R honeypot:honeypot /app

COPY ssh_honeypot.py /app/ssh_honeypot.py

USER honeypot

EXPOSE 2222
CMD ["python", "-u", "/app/ssh_honeypot.py"]
