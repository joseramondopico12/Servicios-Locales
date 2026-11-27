# OmniVision Syslog Visualizer - Node.js Alpine Container
FROM node:20.18.1-alpine

# Working directory
WORKDIR /app

# Copy package requirements
COPY package*.json ./

# Install production dependencies and timezone data
RUN apk add --no-cache tzdata
RUN npm install --omit=dev

# Copy application files
COPY . .
RUN chown -R node:node /app

USER node

# Expose HTTP web server port
EXPOSE 80

# Environment defaults
ENV PORT=80
ENV LOG_FILE=/var/log/syslog/router.log
ENV SURICATA_LOG_FILE=/var/log/suricata/fast.log

# Run server
CMD ["node", "server.js"]
