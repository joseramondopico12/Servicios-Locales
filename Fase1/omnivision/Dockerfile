# MikroVision Syslog Visualizer - Node.js Alpine Container
FROM node:18-alpine

# Working directory
WORKDIR /app

# Copy package requirements
COPY package*.json ./

# Install production dependencies and timezone data
RUN apk add --no-cache tzdata
RUN npm install --only=production

# Copy application files
COPY . .

# Expose HTTP web server port
EXPOSE 80

# Environment defaults
ENV PORT=80
ENV LOG_FILE=/var/log/mikrotik/mikrotik.log

# Run server
CMD ["node", "server.js"]
