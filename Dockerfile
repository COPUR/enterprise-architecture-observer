# syntax=docker/dockerfile:1
FROM golang:1.27.1-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ea-observer ./cmd/ea-observer

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=builder /out/ea-observer /ea-observer
COPY data ./data
USER nonroot:nonroot
EXPOSE 28095
ENTRYPOINT ["/ea-observer"]
CMD ["serve", "--addr", "0.0.0.0:28095", "--status", "/app/data/portfolio-status.json"]
