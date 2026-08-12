FROM node:20-alpine
WORKDIR /app
COPY package.json server.js index.html licenses.json ./
ENV PORT=8787
EXPOSE 8787
CMD ["npm", "start"]
