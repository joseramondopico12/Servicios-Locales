FROM node:20.18.1-alpine

WORKDIR /app

COPY package*.json ./
RUN apk add --no-cache tzdata
RUN npm install --omit=dev

COPY . .
RUN mkdir -p /app/data && chown -R node:node /app

USER node

EXPOSE 80

ENV PORT=80
ENV TZ=Europe/Madrid

CMD ["node", "server.js"]
