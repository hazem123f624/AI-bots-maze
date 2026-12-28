# The central server with its dashboard. Build from the repository root:
#   docker build -f deployment/docker/Dockerfile -t dsf-server .
FROM node:22-bookworm-slim AS dashboard
WORKDIR /src
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --ignore-scripts
COPY dashboard/ ./
RUN npm run typecheck && npm run build

FROM golang:1.27-bookworm AS server
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/dsf-server ./central/cmd/dsf-server
# Distroless has no shell, so directories are made here.
RUN mkdir -p /out/var

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=server /out/dsf-server /usr/local/bin/dsf-server
COPY --from=server --chown=nonroot:nonroot /out/var /var/lib/dsf
COPY --from=dashboard /src/dist /usr/share/dsf/dashboard
USER nonroot
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/dsf-server"]
CMD ["-config", "/etc/dsf/server.json", "run"]
