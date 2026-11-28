# Self-hosted Foreman: the eve server on Node, with sandboxes on Vercel Sandbox.
#
# The build runs when the container starts, not here: `agent/instructions.ts`
# resolves FACTORY_REPO at build time, and `requireEnv` needs the real values,
# which come from the environment (see docker-compose.yml).
FROM node:24-bookworm-slim

# git is used by eve's build tooling; ca-certificates for outbound HTTPS.
RUN apt-get update \
  && apt-get install -y --no-install-recommends git ca-certificates \
  && rm -rf /var/lib/apt/lists/*

RUN npm install -g pnpm@12.21.0

WORKDIR /app

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile

COPY . .

ENV NODE_ENV=production \
  PORT=3000 \
  EVE_TELEMETRY_DISABLED=1

EXPOSE 3000

CMD ["sh", "-c", "pnpm build && exec pnpm start --host 0.0.0.0"]
