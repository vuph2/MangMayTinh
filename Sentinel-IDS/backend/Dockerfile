# Dockerfile cho BACKEND (API). Dung Node 20 ban "slim" cho nhe.
# Cho nguoi moi: Docker dong goi ung dung + moi thu no can vao 1 "container" chay giong nhau o moi may.
FROM node:20-slim
WORKDIR /app
# Cai sẵn iputils-ping + openssl de chuc nang Ping (kiem tra ket noi) va HTTPS tu ky hoat dong trong container
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping openssl && rm -rf /var/lib/apt/lists/*
# Cai thu vien truoc (tan dung cache Docker): chi copy package*.json roi npm ci
COPY backend/package*.json ./
RUN npm ci --omit=dev || npm install --omit=dev
# Copy ma nguon backend
COPY backend/ ./
ENV PORT=3000 BIND_HOST=0.0.0.0
EXPOSE 3000
CMD ["node", "server.js"]
