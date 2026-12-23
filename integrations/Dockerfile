FROM node:26.15.1-alpine3.25@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
# The same corrections as in the runtime stage of the server Dockerfile; the reasons are given there.
# security-hardening.test.py runs both. This image has its own pins and can be updated alone.
RUN node -e "const [a,b,c]=process.versions.node.split('.').map(Number); if (a!==26 || b<15 || (b===15 && c<1)) throw new Error('Node.js 26.15.1 or later 26.x required')"
RUN set -e; fixed=1.38.0-r13; family='(busybox|busybox-binsh|ssl_client)'; work=$(mktemp -d); \
    apk info -v | sort > "$work/before"; \
    apk add --no-cache "busybox=$fixed" "busybox-binsh=$fixed" "ssl_client=$fixed"; \
    apk info -v | sort > "$work/after"; \
    test "$(grep -cxE "$family-$fixed" "$work/after")" = 3; \
    grep -vE "^$family-[0-9]" "$work/before" > "$work/others-before"; \
    grep -vE "^$family-[0-9]" "$work/after" > "$work/others-after"; \
    cmp "$work/others-before" "$work/others-after"; \
    test "$(grep -c . "$work/before")" = "$(grep -c . "$work/after")"; \
    cat "$work/after"; rm -rf "$work"
# npm and npx only install packages. The service has no package and never starts them.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx /root/.npm \
    && hash -r \
    && ! command -v npm && ! command -v npx \
    && test -z "$(ls -A /usr/local/lib/node_modules)"
WORKDIR /app
COPY sbom.mjs service.mjs ./
RUN install -d -o node -g node /state /feedback /exports
USER node
CMD ["node","service.mjs"]
