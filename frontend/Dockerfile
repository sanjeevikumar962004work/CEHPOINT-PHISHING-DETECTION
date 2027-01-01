# Stage 1: Build static Vite production bundle (no secrets passed to frontend build)
FROM node:22-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY index.html vite.config.js ./
COPY src ./src

# Empty base URL keeps all dashboard requests same-origin through Nginx (/api/, /health).
ENV VITE_API_BASE_URL=""
RUN npm run build

# Stage 2: Serve production SPA behind Nginx with backend reverse proxy
FROM nginx:1.27-alpine AS runtime

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1/ >/dev/null || exit 1

CMD ["nginx", "-g", "daemon off;"]
