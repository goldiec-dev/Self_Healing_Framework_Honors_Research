FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY watchdog/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

COPY common/ /srv/common/
COPY watchdog/watchdog.py watchdog/profile.json /srv/

RUN useradd --system --no-create-home watchdog
USER watchdog
WORKDIR /srv
EXPOSE 8081
CMD ["python", "/srv/watchdog.py"]
