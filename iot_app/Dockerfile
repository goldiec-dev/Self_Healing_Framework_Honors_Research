FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY iot_app/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

# Firmware is copied from the signed baseline (tools/make_baseline.py), so the
# image always matches manifest.json. Run make_baseline.py before building.
COPY baseline/files/ /app/
# Attack simulator lives outside /app so it is not part of the baseline.
COPY iot_app/attack/ /opt/attack/
RUN mkdir -p /data

# Runs as root so the simulated attacks can modify /app; the controller's
# restored files are root-owned, which would block repeat demos otherwise.
# Do not add an init process: watchdog/profile.json only allows this command.
CMD ["python", "/app/app.py"]
