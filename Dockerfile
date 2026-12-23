FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production PORT=8080
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY index.mjs index.html ./
EXPOSE 8080
CMD ["node", "index.mjs"]
