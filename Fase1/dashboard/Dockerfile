FROM node:18-alpine

WORKDIR /app

COPY package*.json ./
RUN apk add --no-cache tzdata
RUN npm install --only=production

COPY . .

EXPOSE 80

ENV PORT=80
ENV TZ=Europe/Madrid

CMD ["node", "server.js"]
