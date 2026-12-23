FROM php:8.2-cli-alpine

WORKDIR /app
COPY src ./src
COPY public ./public
COPY tests ./tests

ENV PORT=8080
EXPOSE 8080

CMD ["sh", "-c", "php -S 0.0.0.0:${PORT:-8080} -t /app/public /app/public/index.php"]
