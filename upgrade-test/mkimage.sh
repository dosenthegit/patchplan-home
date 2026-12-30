#!/bin/bash
# Substitute server image: the /app tree of the Dockerfile's final stage (its own COPY lists), on Ubuntu with the
# same Node.js version, because the official base images cannot be fetched here. Not a release image.
set -euo pipefail; src=$1 tag=$2 pkgs=$3; w=$(mktemp -d); mkdir "$w/s" "$w/app"; git -C /home/claude/work/patchplan-home archive "$src" | tar -x -C "$w/s"; cd "$w/s"
node scripts/build.mjs; mkdir -p "$w/app/dist/server" "$w/app/scripts" "$w/app/public" "$w/app/database" "$w/app/integrations" "$w/app/agents/windows" "$w/app/packaging" "$w/app/licenses"
for f in $(sed -n '/^COPY database.mjs home-https/s/^COPY \(.*\) \.\/$/\1/p' Dockerfile); do cp "$f" "$w/app/"; done
cp LICENSE package.json package-lock.json "$w/app/"; cp -r licenses/trivy "$w/app/licenses/"; cp dist/server/index.js "$w/app/dist/server/"; cp integrations/sbom.mjs "$w/app/integrations/"; cp agents/windows/Transport.ps1 "$w/app/agents/windows/"
cp packaging/release-contents.json "$w/app/packaging/"; cp scripts/image-integrity.mjs "$w/app/scripts/"; cp public/model.js "$w/app/public/"; cp database/*.sql "$w/app/database/"; mkdir "$w/app/home-packages"; cp "$pkgs"/* "$w/app/home-packages/"
(cd "$w/app" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null)
cp "$(node -p process.execPath)" "$w/node"; printf '#!/bin/sh\n[ "$2" = --help ]\n' > "$w/trivy"; chmod 755 "$w/trivy" "$w/node"; chmod -R a+rX "$w/app"; chmod 0444 "$w/app/home-packages"/*; chmod 0555 "$w/app/home-packages"; cp -L /usr/lib/x86_64-linux-gnu/libatomic.so.1 /usr/lib/x86_64-linux-gnu/libstdc++.so.6 "$w/"
cat > "$w/Dockerfile" <<'D'
FROM pph-ubuntu:noble
RUN useradd -u 1000 -m node
COPY node trivy /usr/local/bin/
COPY libatomic.so.1 libstdc++.so.6 /usr/lib/x86_64-linux-gnu/
COPY app /app
WORKDIR /app
ENV NODE_ENV=production
RUN mkdir -p /usr/share/patchplan-home/tests && echo prebuilt > /usr/share/patchplan-home/tests/packages-mode && install -d -o node -g node -m 0750 /data && install -o node -g node -m 0640 /dev/null /data/.keep && install -d -o node -g node /exports /feedback
RUN touch /app/.locked-image && node scripts/image-integrity.mjs seal && chmod -R a-w /app
USER 1000:1000
RUN node --input-type=module -e "import {check} from './scripts/image-integrity.mjs'; check('/app')"
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["node", "healthcheck.mjs"]
CMD ["node", "scripts/image-integrity.mjs"]
D
docker build -q -t "$tag" "$w"; chmod -R u+w "$w"; rm -rf "$w"
