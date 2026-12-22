# The analyst console.
#
# Two stages: install and build with the dev dependencies, then ship a runtime
# image with the standalone server and nothing else. The console holds no
# credential of its own - the analyst's token arrives at sign-in and lives in
# that browser's cookie - so the image has no secret baked into it.

FROM node:22-alpine AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json next.config.ts postcss.config.mjs tailwind.config.ts ./
COPY src ./src
# Empty but required: the runtime stage copies it, and `next build` does not
# create it. A missing public/ fails the build rather than the request.
COPY public ./public
RUN npm run build

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3001 HOSTNAME=0.0.0.0

RUN addgroup -g 1001 -S console && adduser -S console -u 1001
COPY --from=build --chown=console:console /app/.next/standalone ./
COPY --from=build --chown=console:console /app/.next/static ./.next/static
COPY --from=build --chown=console:console /app/public ./public

USER console
EXPOSE 3001
CMD ["node", "server.js"]
