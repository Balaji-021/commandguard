FROM node:20-alpine

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev

COPY server ./server
COPY shared ./shared

RUN addgroup -S commandguard && adduser -S commandguard -G commandguard \
    && mkdir -p /app/data \
    && chown -R commandguard:commandguard /app

USER commandguard
ENV PORT=3000
EXPOSE 3000
CMD ["npm", "start"]
