# OmniVision Syslog Visualizer - Node.js Alpine Container
FROM node:20.18.1-alpine

WORKDIR /app

COPY omnivision/package*.json ./
RUN apk add --no-cache tzdata
RUN if [ -f package-lock.json ]; then npm ci --omit=dev; else npm install --omit=dev; fi

COPY shared ./shared
COPY omnivision ./
RUN mkdir -p /app/data && chown -R node:node /app

USER node

EXPOSE 8080

ENV PORT=8080
ENV DATA_DIR=/app/data
ENV LOG_FILE=/var/log/syslog/router.log
ENV SURICATA_LOG_FILE=/var/log/suricata/fast.log
ENV TZ=Europe/Madrid

CMD ["node", "server.js"]
