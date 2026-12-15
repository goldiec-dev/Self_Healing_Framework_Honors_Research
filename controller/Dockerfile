FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY controller/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

COPY common/ /srv/common/
COPY controller/controller.py /srv/

# Stays root: it needs the Docker socket, which is root-equivalent anyway.
WORKDIR /srv
EXPOSE 8080
CMD ["python", "/srv/controller.py"]
