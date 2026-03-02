FROM node:20-alpine AS base
WORKDIR /app

COPY package.json ./
COPY pnpm-workspace.yaml ./
COPY tsconfig.base.json ./
COPY tsconfig.json ./
COPY apps/worker/package.json ./apps/worker/package.json
COPY packages/shared/package.json ./packages/shared/package.json

RUN npm install

COPY apps/worker ./apps/worker
COPY packages/shared ./packages/shared

RUN npm run -w @security-check/shared build && npm run -w @security-check/worker build

CMD ["npm", "run", "-w", "@security-check/worker", "start"]
