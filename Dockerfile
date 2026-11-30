# Static binary on distroless: no shell, no package manager. Runs as any UID, which is what
# OpenShift's restricted-v2 SCC assigns.
FROM docker.io/library/golang:1.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY api api
COPY cmd cmd
COPY internal internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/chaos-operator ./cmd

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/chaos-operator /chaos-operator
USER 65532:65532
ENTRYPOINT ["/chaos-operator"]
