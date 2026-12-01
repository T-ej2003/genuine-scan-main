# syntax=docker/dockerfile:1.7

FROM docker.io/library/node@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20 AS builder

WORKDIR /app
ENV NPM_CONFIG_UPDATE_NOTIFIER=false

COPY package*.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --prefer-offline --no-audit --no-fund

COPY components.json ./
COPY eslint.config.js ./
COPY index.html ./
COPY postcss.config.js ./
COPY tailwind.config.ts ./
COPY tsconfig.app.json ./
COPY tsconfig.incremental-strict.json ./
COPY tsconfig.json ./
COPY tsconfig.node.json ./
COPY vite.config.ts ./
COPY vitest.config.ts ./
COPY public ./public
COPY scripts ./scripts
COPY shared ./shared
COPY src ./src

ARG VITE_API_URL=/api
ARG GIT_SHA=unknown
ARG RELEASE_GIT_SHA=${GIT_SHA}
ARG VITE_APP_ENV=production
ARG VITE_SENTRY_DSN=
ARG RUN_VERIFY=false
ENV VITE_API_URL=${VITE_API_URL}
ENV GIT_SHA=${RELEASE_GIT_SHA}
ENV VITE_APP_ENV=${VITE_APP_ENV}
ENV VITE_SENTRY_DSN=${VITE_SENTRY_DSN}

RUN if [ "$RUN_VERIFY" = "true" ]; then npm run check:security-guardrails \
  && npm run typecheck \
  && npm test; fi \
  && npm run build

FROM public.ecr.aws/docker/library/nginx@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de

# CVE-2026-111497: retain the approved base and pin the signed Alpine security fix.
RUN sed -i 's|^http://|https://|' /etc/apk/repositories \
  && apk add --no-cache brotli-libs=1.2.1-r0 zlib=1.4-r0

ARG GIT_SHA=unknown
ARG RELEASE_GIT_SHA=${GIT_SHA}
LABEL org.opencontainers.image.revision=${RELEASE_GIT_SHA}

COPY nginx.conf /etc/nginx/templates/default.http.conf
COPY nginx.https.conf /etc/nginx/templates/default.https.conf
COPY docker/nginx-entrypoint.sh /usr/local/bin/nginx-entrypoint.sh
COPY --from=builder /app/dist /usr/share/nginx/html

RUN chmod +x /usr/local/bin/nginx-entrypoint.sh

EXPOSE 80 443

CMD ["/usr/local/bin/nginx-entrypoint.sh"]
