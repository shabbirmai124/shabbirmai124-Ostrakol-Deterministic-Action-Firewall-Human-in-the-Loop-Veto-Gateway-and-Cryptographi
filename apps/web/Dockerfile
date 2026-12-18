FROM node:26.15.1-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.base.json ./
COPY packages ./packages
COPY apps ./apps
RUN npm ci && npm run build --workspace=@ostrakol/web

FROM node:26.15.1-bookworm-slim AS runtime
ENV NODE_ENV=production PORT=8080
WORKDIR /app
COPY --from=build --chown=10001:10001 /app/apps/web/server.mjs ./server.mjs
COPY --from=build --chown=10001:10001 /app/apps/web/dist ./dist
USER 10001:10001
EXPOSE 8080
CMD ["node", "server.mjs"]
