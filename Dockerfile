FROM node:22-alpine
WORKDIR /app
COPY package.json README.md LICENSE server.json ./
COPY bin ./bin
COPY lib ./lib
ENV NODE_ENV=production
USER node
ENTRYPOINT ["node", "bin/counterlure-mcp.js"]
