FROM python:3.12-slim
RUN pip install --no-cache-dir --root-user-action=ignore "PyJWT[crypto]>=2.8" "keyring>=25"
# www-data (uid 33) as on the host: the host's www-data Secret Service accepts only that uid over D-Bus
USER www-data
ENV HOME=/tmp PYTHONUNBUFFERED=1 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/dbus-www-data.socket
WORKDIR /app
ARG CACHEBUST=1
COPY actions_auto_approve.py .
EXPOSE 5000
CMD ["python", "actions_auto_approve.py"]
