FROM node:20-slim

WORKDIR /app

COPY package.json ./
# Install exact versions — do NOT upgrade; this must stay on Next.js 16.0.6
RUN npm install --ignore-scripts

COPY . .
RUN npm run build

EXPOSE 3000
CMD ["npm", "start"]
