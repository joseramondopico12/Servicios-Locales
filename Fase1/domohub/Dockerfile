# DomoHub - Microservicio de Domótica y Control Tapo
FROM node:18-alpine

WORKDIR /app

# Copiar manifiesto de dependencias e instalar
COPY package*.json ./
RUN apk add --no-cache tzdata
RUN npm install --only=production

# Copiar código fuente
COPY . .

# Directorio de persistencia
RUN mkdir -p /app/data

EXPOSE 80

ENV PORT=80
ENV TZ=Europe/Madrid

CMD ["node", "server.js"]
