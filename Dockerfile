# Patchplan Home 3.3.0 image.
#
# Every test suite runs during the build (H-03, N-04). The final image copies a marker from each
# test stage, so it cannot be built when a suite fails or is skipped.
#
# Agent packages:
#   PATCHPLAN_PACKAGES=build     (default) built here, UNSIGNED-DEVELOPMENT: installers refuse
#                                 to install them. For development and CI only.
#   PATCHPLAN_PACKAGES=prebuilt  copies release-packages/ that the release builder signed outside
#                                 this build (the private key never enters the build or the image)
#                                 and verifies them against PATCHPLAN_RELEASE_PUBKEY (gate, signing
#                                 scope). Release approval additionally needs the full gate:
#                                 digest-pinned FROM lines and native acceptance evidence.
#
# Base images (K-03): a release requires every external image to be pinned by its registry
# digest (name:tag@sha256:<64 hex>); scripts/release-gate.py refuses anything else. To update a
# base image, resolve the digest of the reviewed tag with
#   docker buildx imagetools inspect node:26.15.1-alpine3.25 --format '{{json .Manifest.Digest}}'
# replace the reference in one commit, rebuild twice (reproducible-build test) and record the
# resolved digests in the server-image acceptance evidence. Never invent a digest.
#
# The only variable in an image reference is PATCHPLAN_PACKAGES, and it selects one of two stages of
# this file. scripts/release-gate.py accepts exactly the instructions used here and refuses every
# other Dockerfile syntax; the build-args stage fails the build for any other package mode.
ARG PATCHPLAN_PACKAGES=build

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS build-args
ARG PATCHPLAN_PACKAGES
RUN case "$PATCHPLAN_PACKAGES" in build|prebuilt) mkdir -p /ok && echo "$PATCHPLAN_PACKAGES" > /ok/packages-mode ;; \
      *) echo "PATCHPLAN_PACKAGES must be build or prebuilt" >&2; exit 1 ;; esac

FROM node:26.15.1-alpine3.25@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS build
WORKDIR /app
COPY package*.json ./
COPY public/ public/
COPY worker/ worker/
COPY scripts/build.mjs scripts/build.mjs
RUN printf '%s\n' \
    'Required for new installations and upgrades: set PATCHPLAN_TIMEZONE at container runtime.' \
    'Use an IANA time zone. Set Europe/Stockholm to preserve schedules from versions that used Stockholm time.' \
    && node scripts/build.mjs

# Go: every module is vetted and tested separately (nested modules are not part of ./...).
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS go-agent
WORKDIR /src
# The Guard cross-language test executes the bootstrap verifier with Python.
RUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*
COPY package.json ./package.json
COPY agents/go/ ./agents/go/
COPY agents/windows/go/ ./agents/windows/go/
COPY guard/ ./guard/
COPY tools/release-sign/ ./tools/release-sign/
COPY packaging/release_verify.py ./packaging/release_verify.py
RUN set -e; command -v python3; test -r packaging/release_verify.py; mkdir -p /out /tests; \
    patchplan_version="$(sed -n 's/.*"linux"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' package.json)"; test -n "$patchplan_version"; \
    for module in agents/go agents/windows/go guard tools/release-sign; do \
      (cd "$module" && go vet ./... && go test -count=1 ./...); \
    done; \
    (cd agents/windows/go && GOOS=windows go vet ./...); \
    (cd guard && GOOS=windows go vet ./...); \
    cd agents/go; \
    for arch in amd64 arm64; do CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags="-s -w -X main.version=$patchplan_version" -o /out/patchplan-agent-linux-$arch .; done; \
    cd ../windows/go; CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/patchplan-windows-inventory.exe .; \
    cd /src/guard; for target in linux-amd64 linux-arm64 windows-amd64; do CGO_ENABLED=0 GOOS=${target%-*} GOARCH=${target#*-} go build -trimpath -o /out/guard-$target .; done; \
    go version > /tests/go.passed

# Node test suite (server, scheduler, network boundary, login limits, packages).
FROM build AS test-node
# Node regression tests invoke OpenSSL, Python and the HTTPS launcher shell tools.
RUN apk add --no-cache python3 openssl curl ca-certificates bash coreutils
RUN for tool in python3 openssl curl bash sha256sum mktemp cp rm; do command -v "$tool" || exit 1; done
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY *.mjs ./
COPY database/ database/
COPY integrations/ integrations/
COPY packaging/ packaging/
COPY agents/ agents/
COPY guard/main.go guard/main.go
COPY scripts/ scripts/
# frontend-safety.test.mjs checks that the compose image tag follows the server version.
COPY compose.yaml compose.yaml
RUN mkdir -p /tests && PATCHPLAN_TIMEZONE=Europe/Stockholm node --test scripts/*.test.mjs > /tests/node.log 2>&1 \
    || { cat /tests/node.log; exit 1; }; tail -n 9 /tests/node.log > /tests/node.passed

# Python suites: release verification (RFC 8032, Go/OpenSSL cross-checks), packaging, launcher,
# enrollment, Guard policy, shared sources, PowerShell structure and two clean builds. The chroot
# installation test needs user namespaces and runs in CI (Linux job), not inside docker build.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS test-python
RUN apt-get update && apt-get install -y --no-install-recommends python3 nodejs openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /repo
COPY . .
RUN set -e; mkdir -p /tests; \
    for t in release-verify release-gate home-build home-online home-enrollment uninstall-receipt local-guard-policy reproducible-build ci-workflow windows-task-policy agent-menu; do \
      python3 -I scripts/$t.test.py >> /tests/python.log 2>&1 || { cat /tests/python.log; exit 1; }; \
    done; \
    python3 -I scripts/check-shared-sources.py >> /tests/python.log; \
    python3 -I scripts/check-ps-structure.py agents/windows/*.ps1 packaging/*.ps1 scripts/*.ps1 >> /tests/python.log; \
    cp /tests/python.log /tests/python.passed

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS packages-build
WORKDIR /work
COPY --from=go-agent /out/ /bin-home/
COPY package.json .
COPY packaging/ packaging/
COPY agents/ agents/
COPY guard/main.go guard/main.go
RUN python3 packaging/build.py /work /bin-home /packages

# The local fallback is for non-production prebuilt tests only. Production
# overrides this single stage with a named local context containing signed packages.
FROM scratch AS release-input
COPY release-packages/ /

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS packages-prebuilt
ARG PATCHPLAN_RELEASE_PUBKEY
ARG PATCHPLAN_RELEASE_INDEX_SHA256
WORKDIR /work
# The gate's signing scope needs exactly these files: the verifier, the gate, package.json
# (component versions of every package, K-10) and the packages. It never sees a private key.
COPY packaging/release_verify.py packaging/release_verify.py
COPY scripts/release-gate.py scripts/release-gate.py
COPY package.json package.json
COPY --from=release-input / /packages/
RUN test -n "$PATCHPLAN_RELEASE_PUBKEY" && python3 -I scripts/release-gate.py /packages --pubkey "$PATCHPLAN_RELEASE_PUBKEY" --scope signing
# Production requires the exact signed release index hash in BuildKit provenance.
# Ordinary local/CI regression builds may omit it.
RUN python3 -I -c 'import hashlib,os,re,sys; from pathlib import Path; h=os.environ.get("PATCHPLAN_RELEASE_INDEX_SHA256",""); sys.exit("Signed release index hash differs") if h and (not re.fullmatch("[a-f0-9]{64}",h) or hashlib.sha256(Path("/packages/RELEASE-INDEX.json").read_bytes()).hexdigest()!=h) else None'

FROM packages-${PATCHPLAN_PACKAGES} AS packages
# This directory contains only public distribution artifacts, never signing keys.
# A release builder may use umask 077. Removing write bits alone would leave root-owned
# 0400 files that UID 1000 cannot read. Normalize both modes after building/verifying.
# Refuse non-regular entries instead of following links or changing permissions elsewhere.
RUN unexpected="$(find /packages -mindepth 1 ! -type f -print)" && test -z "$unexpected" \
    && find /packages -type f -exec chmod 0444 {} + && chmod 0555 /packages

FROM ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy

FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS patched-scanner
COPY scripts/build-scanner.sh /tmp/build-scanner.sh
RUN bash /tmp/build-scanner.sh

FROM scratch AS scanner-export
COPY --from=patched-scanner /out/trivy /trivy

FROM node:26.15.1-alpine3.25@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
WORKDIR /app
ENV NODE_ENV=production
# Node.js 26 before 26.15.1 has a remotely reachable JSON.parse memory corruption
# (CVE-2026-143945). A later base image update must never fall below the fixed release.
RUN node -e "const [a,b,c]=process.versions.node.split('.').map(Number); if (a!==26 || b<15 || (b===15 && c<1)) throw new Error('Node.js 26.15.1 or later 26.x required')"
# The base image has BusyBox 1.38.0-r9. CVE-2026-124747, CVE-2026-38753, CVE-2026-38755 and
# CVE-2025-60876 are corrected in 1.38.0-r13. apk verifies the signatures with the keys of the base
# image. The build stops if exactly this version is not offered or if any other package changes; a
# later version needs a new commit. Remove this step when a reviewed base image has the correction.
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
COPY --from=patched-scanner /out/trivy /usr/local/bin/trivy
COPY LICENSE /app/LICENSE
COPY licenses/trivy/ /app/licenses/trivy/
COPY --from=trivy /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/patchplan-trivy-ca.pem
ENV SSL_CERT_FILE=/etc/ssl/certs/patchplan-trivy-ca.pem
COPY package*.json ./
COPY --from=build /app/dist/server/index.js dist/server/index.js
# Discard the installer and its private dependency tree after use.
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx /root/.npm \
    && hash -r \
    && ! command -v npm && ! command -v npx \
    && node --input-type=module -e "import 'nodemailer'; import 'pdf-lib';"
COPY integrations/sbom.mjs ./integrations/sbom.mjs
COPY database.mjs home-https.mjs network-boundary.mjs healthcheck.mjs home-packages.mjs integration-export.mjs operations.mjs backup.mjs timezone.mjs server-lock.mjs server.mjs schedule.mjs vulnerabilities.mjs trivy-central.mjs windows-central.mjs inventory.mjs patch-management.mjs package-inventory.mjs reports.mjs report-pdf.mjs demo.mjs home-access.mjs home-login.mjs ./
COPY agents/windows/Transport.ps1 agents/windows/Transport.ps1
COPY packaging/release-contents.json packaging/release-contents.json
COPY --from=build-args /ok/packages-mode /usr/share/patchplan-home/tests/packages-mode
COPY --from=packages --chown=0:0 /packages/ /app/home-packages/
COPY scripts/image-integrity.mjs scripts/
COPY --from=build /app/public/model.js public/model.js
COPY database/*.sql database/
# Evidence that every suite ran for this image (the build fails if one fails).
COPY --from=go-agent /tests/go.passed /usr/share/patchplan-home/tests/go.passed
COPY --from=test-node /tests/node.passed /usr/share/patchplan-home/tests/node.passed
COPY --from=test-python /tests/python.passed /usr/share/patchplan-home/tests/python.passed
RUN install -d -o node -g node -m 0750 /data && install -o node -g node -m 0640 /dev/null /data/.keep
RUN install -d -o node -g node /exports /feedback
RUN touch /app/.locked-image && node scripts/image-integrity.mjs seal && chmod -R a-w /app
USER 1000:1000
# Verify the sealed app as the real runtime identity, not only as the build's root user.
RUN node --input-type=module -e "import {check} from './scripts/image-integrity.mjs'; check('/app')"
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["node", "healthcheck.mjs"]
CMD ["node", "scripts/image-integrity.mjs"]
