# The factory's egress proxy for local Docker sandboxes (server.ts).
# Node runs the TypeScript directly; openssl makes the CA and leaf certs.
FROM node:24-bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends openssl ca-certificates \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /proxy
COPY package.json policy.ts certs.ts server.ts ./
RUN mkdir /state && chown node:node /state

ENV EGRESS_PROXY_STATE=/state
VOLUME /state
EXPOSE 3128 3129

USER node
CMD ["node", "server.ts"]
