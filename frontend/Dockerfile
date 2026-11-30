# syntax=docker/dockerfile:1
FROM node:22-alpine AS dev
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
ENV VECTORS_DIR=/vectors
USER node
EXPOSE 5173
CMD ["npm", "run", "dev"]

FROM dev AS build
USER root
RUN npm run build

FROM nginx:1.30-alpine AS prod
# pick up Alpine security fixes published after the base image was built
RUN apk upgrade --no-cache && rm /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080 8443
