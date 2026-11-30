FROM node:22-alpine
WORKDIR /app
COPY package.json README.md LICENSE server.json ./
COPY bin ./bin
COPY lib ./lib
ENV NODE_ENV=production
# No writable config dir in a throwaway container; skip the install key and its proof of work.
ENV COUNTERLURE_MCP_NO_KEY=1
USER node
ENTRYPOINT ["node", "bin/counterlure-mcp.js"]
