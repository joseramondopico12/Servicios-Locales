FROM node:20.18.1-alpine

WORKDIR /app

COPY dashboard/package*.json ./
RUN apk add --no-cache tzdata
RUN if [ -f package-lock.json ]; then npm ci --omit=dev; else npm install --omit=dev; fi

COPY shared ./shared
COPY dashboard ./
RUN mkdir -p /app/data /app/data/backups && chown -R node:node /app

USER node

EXPOSE 3000

ENV PORT=3000
ENV TZ=Europe/Madrid

CMD ["node", "server.js"]
