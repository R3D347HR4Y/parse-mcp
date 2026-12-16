# Parse MCP Server Dockerfile
# Multi-stage build for optimal image size

# Build stage
FROM node:22-alpine AS builder

WORKDIR /app

# Copy package files and source
COPY package*.json ./
COPY tsconfig.json ./
COPY src/ ./src/

# Install dependencies (skip prepare to avoid build before source is ready)
RUN npm ci --ignore-scripts

# Build TypeScript
RUN npm run build

# Production stage
FROM node:22-alpine AS production

WORKDIR /app

# Create non-root user for security
RUN addgroup -g 1001 -S mcpuser && \
    adduser -S mcpuser -u 1001

# Copy package files
COPY package*.json ./

# Install production dependencies only (skip prepare script since we copy pre-built files)
# npm/corepack are removed afterwards: nothing installs packages at runtime.
RUN npm ci --omit=dev --ignore-scripts && \
    npm cache clean --force && \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
      /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /root/.npm

# Copy built files from builder
COPY --from=builder /app/dist ./dist

# Files stay owned by root and read-only for the runtime user
# (compatible with readOnlyRootFilesystem in Kubernetes).
ENV NODE_ENV=production

# Numeric UID so Kubernetes can verify runAsNonRoot
USER 1001

# Parse connection (PARSE_SERVER_URL, PARSE_APP_ID, PARSE_MASTER_KEY, ...) and
# auth (MCP_AUTH_TOKENS or MCP_AUTH_TOKEN_SHA256) are provided at runtime.
# In HTTP mode the server refuses to start without an auth token.
ENV MCP_TRANSPORT="http"
ENV MCP_PORT="3000"
ENV MCP_HOST="0.0.0.0"

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:3000/health >/dev/null || exit 1

# Run the MCP server
CMD ["node", "dist/index.js"]

# Labels
LABEL org.opencontainers.image.title="Parse MCP Server"
LABEL org.opencontainers.image.description="MCP Server for AI agents to interact with Parse Server instances - explore databases, query classes, troubleshoot, and safely modify data"
LABEL org.opencontainers.image.source="https://github.com/R3D347HR4Y/parse-mcp"
LABEL org.opencontainers.image.url="https://github.com/R3D347HR4Y/parse-mcp"
LABEL org.opencontainers.image.documentation="https://github.com/R3D347HR4Y/parse-mcp#readme"
LABEL org.opencontainers.image.vendor="Eliott Guillaumin"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.version="1.0.3"

