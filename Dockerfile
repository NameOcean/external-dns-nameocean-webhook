FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /webhook .

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source=https://github.com/NameOcean/external-dns-nameocean-webhook
LABEL org.opencontainers.image.description="external-dns webhook provider for NameOcean DNS"
LABEL org.opencontainers.image.licenses=Apache-2.0
COPY --from=build /webhook /webhook
USER 65532:65532
EXPOSE 8888 8080
ENTRYPOINT ["/webhook"]
