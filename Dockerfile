# syntax=docker/dockerfile:1
# 24.22.1: the 21 October 2026 security release, which fixes HTTP2Shell / Node2Shell (CVE-2026-111497).
# `docker build --target test .` runs the unit suite, the declaration check and the manifest
# check. That stage is not a parent of the demo image, so `docker build .` does not run it.
# The TLS suite mints certificates with the openssl command.
FROM node:26.13.1-alpine AS test
WORKDIR /src
RUN apk add --no-cache openssl
COPY package.json package-lock.json VERSION ./
COPY packages/oidc-caep-client/package.json packages/oidc-caep-client/
COPY demo/package.json demo/
RUN npm ci --workspaces --include-workspace-root
COPY . .
RUN npm test && npm run test:types && node scripts/version.mjs --check-manifests

FROM node:26.13.1-alpine

ENV NODE_ENV=production
WORKDIR /app

# Install workspace dependencies first for better layer caching.
COPY package.json package-lock.json ./
COPY packages/oidc-caep-client/package.json packages/oidc-caep-client/
COPY demo/package.json demo/
RUN npm ci --omit=dev --workspaces --include-workspace-root && npm cache clean --force

COPY packages/oidc-caep-client/src packages/oidc-caep-client/src
COPY demo/server.js demo/
COPY demo/public demo/public

USER node
EXPOSE 3000
ENV PORT=3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s \
  CMD wget -qO- http://127.0.0.1:${PORT}/ >/dev/null || exit 1
CMD ["node", "demo/server.js"]
