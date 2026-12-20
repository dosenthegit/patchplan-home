FROM node:26-bookworm-slim
WORKDIR /app
COPY sbom.mjs service.mjs ./
RUN install -d -o node -g node /state /feedback /exports
USER node
CMD ["node","service.mjs"]
