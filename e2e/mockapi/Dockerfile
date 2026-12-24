# Standard library only: builds without downloading modules.
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY e2e/mockapi/main.go .
RUN CGO_ENABLED=0 go build -o /mockapi main.go

FROM alpine:3.21
COPY --from=build /mockapi /usr/local/bin/mockapi
# Runs as root to bind port 80; this is a throwaway test container only.
EXPOSE 80
HEALTHCHECK --interval=2s --timeout=2s --retries=15 CMD wget -q -O /dev/null http://127.0.0.1/healthz || exit 1
ENTRYPOINT ["mockapi"]
