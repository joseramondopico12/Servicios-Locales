'use strict';

const http = require('http');

const CONTAINER_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;

class DockerUnavailableError extends Error {
    constructor(message, statusCode = 503) {
        super(message);
        this.name = 'DockerUnavailableError';
        this.statusCode = statusCode;
    }
}

function isValidContainerId(id) {
    return typeof id === 'string' && CONTAINER_ID_REGEX.test(id);
}

function getDockerTransportOptions() {
    const proxyUrl = (process.env.DOCKER_PROXY_URL || '').trim();
    if (proxyUrl) {
        const parsed = new URL(proxyUrl);
        return {
            hostname: parsed.hostname,
            port: parsed.port ? Number(parsed.port) : 2375
        };
    }
    const socketPath = (process.env.DOCKER_SOCKET_PATH || '').trim();
    if (socketPath) {
        return { socketPath };
    }
    return {
        hostname: 'docker-socket-proxy',
        port: 2375
    };
}

function dockerRequest(apiPath, method = 'GET', bodyObj = null, timeoutMs = 5000) {
    return new Promise((resolve, reject) => {
        const transport = getDockerTransportOptions();
        const headers = {};
        let payload = null;

        if (bodyObj !== null) {
            payload = JSON.stringify(bodyObj);
            headers['Content-Type'] = 'application/json';
            headers['Content-Length'] = Buffer.byteLength(payload);
        }

        const options = {
            ...transport,
            path: apiPath,
            method,
            headers,
            timeout: timeoutMs
        };

        const req = http.request(options, (res) => {
            let data = '';
            res.on('data', (chunk) => {
                data += chunk;
            });
            res.on('end', () => {
                if (res.statusCode >= 200 && res.statusCode < 300) {
                    if (!data.trim()) return resolve({ status: res.statusCode, ok: true });
                    try {
                        return resolve(JSON.parse(data));
                    } catch (_) {
                        return resolve(data);
                    }
                }
                const err = new DockerUnavailableError(
                    `Docker API respondió HTTP ${res.statusCode}`,
                    res.statusCode === 403 ? 403 : 502
                );
                return reject(err);
            });
        });

        req.on('timeout', () => {
            req.destroy();
            reject(new DockerUnavailableError('Tiempo de espera agotado conectando con Docker Proxy', 504));
        });

        req.on('error', (err) => {
            reject(new DockerUnavailableError(`Docker Proxy no disponible: ${err.code || err.message}`, 503));
        });

        if (payload) req.write(payload);
        req.end();
    });
}

module.exports = {
    DockerUnavailableError,
    isValidContainerId,
    dockerRequest
};
