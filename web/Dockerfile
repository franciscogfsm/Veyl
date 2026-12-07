# syntax=docker/dockerfile:1
# Dashboard for the one-machine install: served by Caddy on the same address as the engine,
# so the browser calls the API same-origin (no CORS, no separate URL to configure).
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY . .
ARG NEXT_PUBLIC_SITE_URL=http://localhost:3000
# "/" = same origin: lib/console.tsx strips the trailing slash, so calls go to /api/v1/...
ENV NEXT_PUBLIC_VEYL_API_URL=/ NEXT_PUBLIC_SITE_URL=$NEXT_PUBLIC_SITE_URL VEYL_STANDALONE=1 NEXT_TELEMETRY_DISABLED=1
# Next's build cache survives between builds, so an update rebuilds only changed pages.
RUN --mount=type=cache,target=/app/.next/cache npm run build

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production PORT=3000 HOSTNAME=0.0.0.0 NEXT_TELEMETRY_DISABLED=1
COPY --from=build --chown=node:node /app/.next/standalone ./
COPY --from=build --chown=node:node /app/.next/static ./.next/static
COPY --from=build --chown=node:node /app/public ./public
USER node
EXPOSE 3000
CMD ["node", "server.js"]
