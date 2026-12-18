FROM node:26.15.1-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.base.json ./
COPY packages ./packages
COPY apps ./apps
COPY policies ./policies
RUN npm ci && npm run build --workspace=@ostrakol/policy-engine && npm run build --workspace=@ostrakol/gateway && npm prune --omit=dev

FROM node:26.15.1-bookworm-slim AS runtime
ENV NODE_ENV=production PORT=4320
WORKDIR /app
COPY --from=build --chown=10001:10001 /app/node_modules ./node_modules
COPY --from=build --chown=10001:10001 /app/package.json ./package.json
COPY --from=build --chown=10001:10001 /app/packages/policy-engine/package.json ./packages/policy-engine/package.json
COPY --from=build --chown=10001:10001 /app/packages/policy-engine/dist ./packages/policy-engine/dist
COPY --from=build --chown=10001:10001 /app/apps/gateway/package.json ./apps/gateway/package.json
COPY --from=build --chown=10001:10001 /app/apps/gateway/dist ./apps/gateway/dist
COPY --from=build --chown=10001:10001 /app/apps/gateway/migrations ./apps/gateway/migrations
COPY --from=build --chown=10001:10001 /app/policies/default.yaml ./policies/default.yaml
USER 10001:10001
EXPOSE 4320
CMD ["node", "apps/gateway/dist/server.js"]
