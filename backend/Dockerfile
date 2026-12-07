# syntax=docker/dockerfile:1.7

FROM docker.io/library/node@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20 AS patched-debian

# Use authenticated HTTPS before the base APT downloads any package.
RUN sed -i 's|http://deb.debian.org/|https://deb.debian.org/|g' /etc/apt/sources.list.d/debian.sources \
  && awk '/^URIs:/ { seen=1; if ($0 !~ /^URIs: https:\/\/deb.debian.org\/(debian|debian-security) *$/) exit 1 } END { if (!seen) exit 1 }' /etc/apt/sources.list.d/debian.sources \
  && node -e 'require("node:fs").writeFileSync("/tmp/apt-ca.pem", require("node:tls").getCACertificates("bundled").join("\n") + "\n")' \
  && apt-get -o Acquire::https::CAInfo=/tmp/apt-ca.pem -o Acquire::https::AllowRedirect=false -o Acquire::Retries=0 update \
  && apt-get -o Acquire::https::CAInfo=/tmp/apt-ca.pem -o Acquire::https::AllowRedirect=false -o Acquire::Retries=0 install -y --no-install-recommends \
    apt=2.6.2 libapt-pkg6.0=2.6.2 \
    libpam-modules=1.5.2-6+deb12u3 libpam-modules-bin=1.5.2-6+deb12u3 \
    libpam-runtime=1.5.2-6+deb12u3 libpam0g=1.5.2-6+deb12u3 \
    libzstd1=1.5.4+dfsg2-5+deb12u1 zlib1g=1:1.2.13.dfsg-1+deb12u1 \
    openssl ca-certificates \
  && rm -f /tmp/apt-ca.pem \
  && rm -rf /var/lib/apt/lists/*

FROM patched-debian AS deps

WORKDIR /workspace/backend
ENV NPM_CONFIG_UPDATE_NOTIFIER=false

COPY backend/package*.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --prefer-offline --no-audit --no-fund \
  && ln -s /workspace/backend/node_modules /workspace/node_modules

FROM deps AS builder

ARG RUN_VERIFY=false
ARG GIT_SHA=unknown
ARG RELEASE_GIT_SHA=${GIT_SHA}
ARG SOURCE_CONTRACT_SHA256=unbound
ARG MIGRATION_SET_DIGEST=unbound
ARG BUILD_TIMESTAMP=unbound
COPY backend/prisma ./prisma
COPY backend/prisma.config.ts ./prisma.config.ts
RUN npx prisma generate

COPY backend/tsconfig.json ./tsconfig.json
COPY backend/src ./src
COPY backend/tests ./tests
COPY backend/scripts ./scripts
COPY scripts/smoke-release.mjs ./scripts/release-smoke/smoke-release.mjs
COPY scripts/lib/staging-smoke-totp.mjs ./scripts/release-smoke/lib/staging-smoke-totp.mjs
# Connector release binaries are large and historical installers are not needed in
# the backend image. Build a latest-only runtime payload so production cannot
# accidentally serve old connector releases as the launch-required connector.
COPY backend/local-print-agent/releases ./local-print-agent/releases
RUN node scripts/create-connector-runtime-assets.mjs ./local-print-agent/releases ./local-print-agent-runtime
COPY shared ../shared
RUN if [ "$RUN_VERIFY" = "true" ]; then npm test; else npm run build; fi \
  && npm prune --omit=dev --no-audit --no-fund

FROM patched-debian AS runtime

WORKDIR /app
ARG GIT_SHA=unknown
ARG RELEASE_GIT_SHA=${GIT_SHA}
ARG SOURCE_CONTRACT_SHA256=unbound
ARG MIGRATION_SET_DIGEST=unbound
ARG BUILD_TIMESTAMP=unbound
ENV NODE_ENV=production
ENV PORT=4000
ENV GIT_SHA=${GIT_SHA}
ENV RELEASE_GIT_SHA=${RELEASE_GIT_SHA}
ENV RUN_DB_MIGRATIONS_ON_START=false
LABEL org.opencontainers.image.revision=${RELEASE_GIT_SHA} \
  org.opencontainers.image.created=${BUILD_TIMESTAMP} \
  com.mscqr.rls.source-contract-sha256=${SOURCE_CONTRACT_SHA256} \
  com.mscqr.rls.migration-set-digest=${MIGRATION_SET_DIGEST}
RUN apt-get update \
  && apt-get install -y --no-install-recommends postgresql-client \
  && rm -rf /var/lib/apt/lists/* \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx \
  && rm -rf /root/.npm

COPY --chown=node:node backend/package*.json ./
COPY --chown=node:node backend/prisma ./prisma
COPY --chown=node:node backend/prisma.config.ts ./prisma.config.ts
COPY --chown=node:node backend/scripts ./scripts
COPY --chown=node:node scripts/aws/production-app-only-database-verifier.mjs ./scripts/aws/production-app-only-database-verifier.mjs
COPY --chown=node:node scripts/aws/production-app-only-verifier-runtime.mjs ./scripts/aws/production-app-only-verifier-runtime.mjs
COPY --chown=node:node scripts/aws/production-app-only-requirements-runtime.mjs ./scripts/aws/production-app-only-requirements-runtime.mjs
COPY --chown=node:node backend/scripts/production-read-only-database-config.mjs ./backend/scripts/production-read-only-database-config.mjs
COPY --chown=node:node scripts/aws/production-green-stage-b-contract.mjs ./scripts/aws/production-green-stage-b-contract.mjs
COPY --chown=node:node scripts/aws/production-security-rebaseline-transport.mjs ./scripts/aws/production-security-rebaseline-transport.mjs
COPY --chown=node:node scripts/aws/production-rls-catalogue-probe-config.mjs ./scripts/aws/production-rls-catalogue-probe-config.mjs
COPY --chown=node:node scripts/aws/production-rls-catalogue-probe-runtime.mjs ./scripts/aws/production-rls-catalogue-probe-runtime.mjs
COPY --chown=node:node scripts/aws/production-printing-routine-delta-executor.cjs ./scripts/aws/production-printing-routine-delta-executor.cjs
COPY --chown=node:node scripts/aws/production-49-object-executor.cjs ./scripts/aws/production-49-object-executor.cjs
COPY --chown=node:node scripts/aws/production-49-object-scope.json ./scripts/aws/production-49-object-scope.json
COPY --chown=node:node scripts/aws/production-seven-routine-executor.cjs ./scripts/aws/production-seven-routine-executor.cjs
COPY --chown=node:node scripts/aws/production-printing-restoration-executor.cjs ./scripts/aws/production-printing-restoration-executor.cjs
COPY --chown=node:node scripts/aws/production-printing-restoration-scope.json ./scripts/aws/production-printing-restoration-scope.json
COPY --chown=node:node scripts/aws/production-seven-routine-scope.json ./scripts/aws/production-seven-routine-scope.json
COPY --chown=node:node scripts/aws/production-b03-delta-executor.cjs ./scripts/aws/production-b03-delta-executor.cjs
COPY --chown=node:node scripts/security/production-rotation-state-inventory.mjs ./scripts/production-rotation-state-inventory.mjs
COPY --chown=node:node scripts/aws/production-green-stage-b-contract.mjs ./scripts/production-green-stage-b-contract.mjs
COPY --chown=node:node documents/security/mscqr_staging_rls_shared_batch_phase_apply_2026-07-15.sql ./documents/security/
COPY --chown=node:node documents/security/mscqr_staging_rls_shared_batch_phase_rollback_2026-07-15.sql ./documents/security/
COPY --chown=node:node documents/security/mscqr_staging_rls_shared_batch_phase_verify_2026-07-15.sql ./documents/security/
# Runtime only needs the connector release manifest plus latest-release assets.
# Historical installers stay out of /app to reduce image size and avoid stale
# connector downloads while WebSocket production printing requires 2026.6.25+.
COPY --from=builder --chown=node:node /workspace/backend/local-print-agent-runtime ./local-print-agent
COPY --chown=node:node backend/docker/start-runtime.sh /usr/local/bin/start-runtime.sh
COPY --from=builder --chown=node:node /workspace/backend/node_modules ./node_modules
COPY --from=builder --chown=node:node /workspace/backend/dist ./dist
COPY --from=builder --chown=node:node /workspace/backend/scripts/release-smoke ./scripts/release-smoke
RUN node -e 'const fs = require("node:fs"); const source = process.env.RELEASE_GIT_SHA || ""; const gitSha = /^[0-9a-f]{40}$/.test(source) ? source : "unknown"; fs.writeFileSync("/app/image-source.json", JSON.stringify({ gitSha }), { mode: 0o444 });'
RUN chmod +x /usr/local/bin/start-runtime.sh

EXPOSE 4000

USER node

CMD ["/usr/local/bin/start-runtime.sh"]

FROM patched-debian AS production-rls-executor

WORKDIR /app
ARG GIT_SHA=unknown
ARG RELEASE_GIT_SHA=${GIT_SHA}
ARG SOURCE_CONTRACT_SHA256=unbound
ARG MIGRATION_SET_DIGEST=unbound
ARG BUILD_TIMESTAMP=unbound
ENV NODE_ENV=production
ENV GIT_SHA=${GIT_SHA}
ENV RELEASE_GIT_SHA=${RELEASE_GIT_SHA}
LABEL org.opencontainers.image.revision=${RELEASE_GIT_SHA} \
  org.opencontainers.image.created=${BUILD_TIMESTAMP} \
  com.mscqr.rls.source-contract-sha256=${SOURCE_CONTRACT_SHA256} \
  com.mscqr.rls.migration-set-digest=${MIGRATION_SET_DIGEST} \
  org.opencontainers.image.title=mscqr-production-rls-executor
RUN apt-get update \
  && apt-get install -y --no-install-recommends postgresql-client \
  && rm -rf /var/lib/apt/lists/* \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx \
  && rm -rf /root/.npm \
  && install -d -m 0700 -o node -g node /var/run/mscqr-successor
COPY --chown=node:node backend/package*.json ./
COPY --chown=node:node backend/prisma ./prisma
COPY --chown=node:node backend/prisma.config.ts ./prisma.config.ts
COPY --chown=node:node backend/scripts ./scripts
COPY --chown=node:node scripts/security/production-rotation-state-inventory.mjs ./scripts/production-rotation-state-inventory.mjs
COPY --chown=node:node scripts/aws/production-green-stage-b-contract.mjs ./scripts/production-green-stage-b-contract.mjs
COPY --from=builder --chown=node:node /workspace/backend/node_modules ./node_modules
COPY --chown=node:node scripts/aws/production-rls-successor-executor.mjs scripts/aws/production-printing-routine-delta-executor.cjs scripts/aws/production-root-attestation-key.mjs ./scripts/aws/
COPY --chown=node:node scripts/rls/production-successor ./scripts/rls/production-successor
COPY --chown=node:node scripts/rls/sql/generated ./scripts/rls/sql/generated
COPY --chown=node:node documents/security/rls-program/generated ./documents/security/rls-program/generated
VOLUME ["/var/run/mscqr-successor"]
USER node
ENTRYPOINT ["node", "scripts/production-full-rls-green-executor.mjs"]
CMD []

FROM docker.io/library/node@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20 AS d15-catalog-readback
WORKDIR /app
ARG RELEASE_GIT_SHA=unknown
ENV RELEASE_GIT_SHA=${RELEASE_GIT_SHA}
ENV D15_EXECUTOR_SOURCE_SHA=${RELEASE_GIT_SHA}
LABEL org.opencontainers.image.revision=${RELEASE_GIT_SHA}
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-client ca-certificates \
  && rm -rf /var/lib/apt/lists/*
COPY --chown=node:node scripts/aws/d15-catalog-readback-contract.mjs scripts/aws/d15-catalog-readback-runtime.mjs scripts/aws/read-production-printing-catalog.sql ./scripts/aws/
COPY --chown=node:node scripts/aws/keys/mscqr-production-rls-approval-public.pub scripts/aws/keys/eu-west-2-rds-ca.crt ./scripts/aws/keys/
USER node
ENTRYPOINT ["node", "/app/scripts/aws/d15-catalog-readback-runtime.mjs"]
CMD []

FROM runtime AS production-rls-canary

ARG GIT_SHA=unknown
ARG RELEASE_GIT_SHA=${GIT_SHA}
ARG SOURCE_CONTRACT_SHA256=unbound
ARG MIGRATION_SET_DIGEST=unbound
ARG BUILD_TIMESTAMP=unbound
LABEL org.opencontainers.image.revision=${RELEASE_GIT_SHA} \
  org.opencontainers.image.created=${BUILD_TIMESTAMP} \
  com.mscqr.rls.source-contract-sha256=${SOURCE_CONTRACT_SHA256} \
  com.mscqr.rls.migration-set-digest=${MIGRATION_SET_DIGEST} \
  org.opencontainers.image.title=mscqr-production-rls-canary
ENTRYPOINT ["node", "scripts/production-green-application-canary.mjs"]
CMD []
