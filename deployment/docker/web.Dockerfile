# syntax=docker/dockerfile:1.12
# Axiom web app image (M8): static build served by unprivileged nginx (uid 101) on :8080.
#   docker build -f deployment/docker/web.Dockerfile --build-arg OIDC_AUTHORITY=https://id.example.com/realms/axiom -t axiom-web .
# The browser app is same-origin with the API: nginx proxies /api/ to the API service, so
# VITE_API_BASE is the relative /api/v1 and connect-src stays 'self' + the OIDC origin.
# The CSP served as an HTTP header is the build's own <meta> CSP plus frame-ancestors 'none'
# (frame-ancestors is ignored in <meta>). The build refuses mocks and inline scripts
# (apps/web/build/check-dist.mjs).

FROM docker.io/library/node:22.24.0-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS build
ARG OIDC_AUTHORITY=http://127.0.0.1:8080/realms/axiom
ARG OIDC_CLIENT_ID=axiom-web
ARG API_UPSTREAM=axiom-server:8080
WORKDIR /src
COPY packages ./packages
COPY apps/web ./apps/web
COPY deployment/docker/nginx.conf.template /tmp/nginx.conf.template
WORKDIR /src/apps/web
ENV VITE_OIDC_AUTHORITY=${OIDC_AUTHORITY} VITE_OIDC_CLIENT_ID=${OIDC_CLIENT_ID} VITE_API_BASE=/api/v1 VITE_AXIOM_MOCKS=0
RUN npm ci --ignore-scripts --no-audit --no-fund \
 && npm run build \
 && node build/check-dist.mjs \
 && csp="$(grep -o 'http-equiv="Content-Security-Policy" content="[^"]*"' dist/index.html | sed 's/.*content="//; s/"$//')" \
 && test -n "$csp" \
 && case "$API_UPSTREAM" in *[!A-Za-z0-9.:-]*) echo "invalid API_UPSTREAM" >&2; exit 1;; esac \
 && sed -e "s|@@CSP@@|${csp}; frame-ancestors 'none'|" -e "s|@@API_UPSTREAM@@|${API_UPSTREAM}|" /tmp/nginx.conf.template > /tmp/nginx.conf \
 && ! grep -q '@@' /tmp/nginx.conf

FROM docker.io/nginxinc/nginx-unprivileged:1.31.7-alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e AS web
LABEL org.opencontainers.image.title="axiom-web" \
      org.opencontainers.image.source="https://github.com/dataanalystram/testtool"
# The pinned digest can lag Alpine security releases: apply the fixed packages at build time
# (trivy fails the build on any fixable HIGH/CRITICAL), then drop back to the unprivileged user.
USER 0:0
RUN apk upgrade --no-cache && rm -rf /var/cache/apk/*
COPY --from=build --chown=0:0 --chmod=0444 /tmp/nginx.conf /etc/nginx/nginx.conf
COPY --from=build --chown=0:0 /src/apps/web/dist /usr/share/nginx/html
USER 101:101
EXPOSE 8080
HEALTHCHECK NONE
ENTRYPOINT ["nginx", "-g", "daemon off;"]
