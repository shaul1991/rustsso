# syntax=docker/dockerfile:1
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM node:22-alpine AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build \
 && cp -r .next/static .next/standalone/.next/static \
 && chmod -R a+rX .next/standalone

FROM node:22-alpine AS runtime
WORKDIR /app
# `node server.js` is all that runs: without npm, what npm bundles is neither shipped nor scanned.
RUN apk upgrade --no-cache \
 && rm -rf /usr/local/lib/node_modules /opt/yarn-* \
      /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
      /usr/local/bin/yarn /usr/local/bin/yarnpkg
# Sized for a 256 MiB / 0.25 CPU container: heap is capped well below the limit.
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3000 \
    NODE_OPTIONS=--max-old-space-size=160
COPY --from=build /app/.next/standalone ./
USER 10001:10001
EXPOSE 3000
CMD ["node", "server.js"]
