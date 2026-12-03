FROM node:20-bookworm-slim
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY . .
ENV MAX_BYTES=104857600 CHUNK_BYTES=16777216 DAILY_QUOTA_BYTES=524288000 MAX_DAYS=7 DEFAULT_DAYS=1
RUN mkdir -p /app/data && chown -R node:node /app
USER node
CMD ["node","server.js"]
