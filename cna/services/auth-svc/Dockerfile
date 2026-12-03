FROM node:22-alpine

WORKDIR /app

COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --omit=dev; else npm install --omit=dev; fi \
    && npm cache clean --force

COPY index.js app.js config.js clients.js jwt.js passwords.js policy.js revocations.js metrics.js logger.js clients.json ./

RUN mkdir -p /data && chown node:node /data

USER node

CMD ["node", "index.js"]
