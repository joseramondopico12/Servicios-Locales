FROM node:18-alpine

WORKDIR /app

COPY package*.json ./
RUN apk add --no-cache tzdata
RUN npm install --omit=dev --silent

COPY . .

ENV PORT=80 \
    NODE_ENV=production \
    TZ=Europe/Madrid

EXPOSE 80

CMD ["node", "server.js"]
