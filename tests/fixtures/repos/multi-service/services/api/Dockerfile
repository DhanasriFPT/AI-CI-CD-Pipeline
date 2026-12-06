FROM node:20-alpine
WORKDIR /app
COPY . .
RUN npm ci && npm run build
USER node
CMD ["node","dist/main.js"]
