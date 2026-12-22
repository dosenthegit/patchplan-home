FROM node:26.15.1-alpine3.25@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
WORKDIR /app
COPY sbom.mjs service.mjs ./
RUN install -d -o node -g node /state /feedback /exports
USER node
CMD ["node","service.mjs"]
