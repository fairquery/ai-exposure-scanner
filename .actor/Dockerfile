FROM apify/actor-node:22 AS builder
COPY package*.json ./
RUN npm install --include=dev --audit=false --fund=false
COPY . ./
RUN npm run build

FROM apify/actor-node:22
COPY package*.json ./
RUN npm --quiet set progress=false \
 && npm install --omit=dev --omit=optional --audit=false --fund=false \
 && echo "Installed NPM packages:" && (npm list --omit=dev --all || true)
COPY --from=builder /usr/src/app/dist ./dist
COPY . ./
CMD ["node", "dist/main.js"]
