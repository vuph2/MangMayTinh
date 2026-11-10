# Dockerfile cho FRONTEND (giao dien tinh, chay bang serve.js - khong can build).
FROM node:20-slim
WORKDIR /app
COPY frontend/ ./
ENV PORT=5173 HOST=0.0.0.0
EXPOSE 5173
CMD ["node", "serve.js"]
