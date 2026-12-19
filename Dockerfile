# The scanboard CLI in an image: only so scanboard can test its image checks on itself (scout, and the secret scan of
# the image) with `pnpm dev --build`. Not published: scanboard ships on npm.
# Node to the patch, in both stages: a scanner can tell from the tag which fixes it has (only a full version says)
FROM node:26.15.1-alpine AS build
WORKDIR /app
# Node 26 no longer ships corepack: installed with npm, it then provides the pnpm version in package.json
RUN npm install -g corepack@0.36.0 && corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY tsconfig.json tsconfig.build.json ./
COPY src src
RUN pnpm build

# what npm would install: the compiled CLI, the schema and the skill; no runtime dependencies
FROM node:26.15.1-alpine
# the OS fixes Alpine published after the node image was built; and node only: npm (with its own dependencies) would
# ship unused, and Scout would report its CVEs
RUN apk upgrade --no-cache \
  && rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx
WORKDIR /app
ENV NODE_ENV=production
COPY package.json scanboard.schema.json README.md LICENSE ./
COPY plugins/scanboard/skills plugins/scanboard/skills
COPY --from=build /app/dist dist
USER node
# the CLI answers: node starts and the compiled code loads (a container runs one scan, so this only reports while it does)
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 CMD ["node", "dist/cli.mjs", "--version"]
ENTRYPOINT ["node", "dist/cli.mjs"]
CMD ["--help"]
