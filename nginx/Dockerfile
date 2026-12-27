# Stable branch with OpenSSL 3.5, which X25519MLKEM768 needs. Check https://nginx.org for the current stable branch:
# 1.28 stopped getting security fixes in April 2026.
# The master process starts as root to open ports 80 and 443; the workers that talk to clients run as "nginx".
# docker-compose.yml takes away every capability except the four that this needs.
#trivy:ignore:DS-0002
FROM nginx:1.30-alpine
# Take the latest Alpine security fixes, because the base image can lag behind them
RUN apk upgrade --no-cache
