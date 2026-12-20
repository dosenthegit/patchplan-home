# Deliberately separate, local-only derived image. NOT RELEASE APPROVED.
# Never use this Dockerfile for release evidence or upload to a registry.
FROM patchplan-home:3.3.0-rc3
USER 0:0
LABEL org.patchplan.variant="synology-lab" org.patchplan.release-approved="false" org.patchplan.warning="SYNOLOGY LAB - NOT RELEASE APPROVED"
COPY transform-image.mjs /tmp/patchplan-synology-transform.mjs
RUN node --input-type=module -e "import {check} from '/app/scripts/image-integrity.mjs'; check('/app')" \
    && node /tmp/patchplan-synology-transform.mjs \
    && chmod u+w /app \
    && rm /tmp/patchplan-synology-transform.mjs /app/.image-sha256 \
    && printf '%s\n' 'SYNOLOGY LAB - NOT RELEASE APPROVED' > /app/NOT-RELEASE-APPROVED.txt \
    && node /app/scripts/image-integrity.mjs seal \
    && chmod a-w /app/NOT-RELEASE-APPROVED.txt /app/.image-sha256 /app
USER 1000:1000
RUN node --input-type=module -e "import {check} from '/app/scripts/image-integrity.mjs'; check('/app')"
