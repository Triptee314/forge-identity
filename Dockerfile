# syntax=docker/dockerfile:1

# ---- Stage 1: build ----
FROM golang:1.24-alpine AS build
# If a dependency needs a newer Go, Go may fetch the right toolchain itself
ENV GOTOOLCHAIN=auto
RUN apk add --no-cache git

# buf is copied as a finished program, so its Go version no longer matters
COPY --from=bufbuild/buf:1.50.0 /usr/local/bin/buf /usr/local/bin/buf

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

# The code generators. protoc-gen-go uses the SAME version as your project's protobuf library,
# so the generated code always matches what it is compiled against.
RUN go install google.golang.org/protobuf/cmd/protoc-gen-go@$(go list -m -f '{{.Version}}' google.golang.org/protobuf) \
 && go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1

# The contracts arrive from the "contracts" context that docker-compose provides
COPY --from=contracts /proto /contracts/proto
COPY --from=contracts /buf.yaml /contracts/buf.yaml
COPY buf.gen.docker.yaml .
RUN PATH="$PATH:/go/bin" buf generate /contracts --template buf.gen.docker.yaml

COPY . .
RUN CGO_ENABLED=0 go build -o /out/identity ./cmd/identity \
 && CGO_ENABLED=0 go build -o /out/seed ./cmd/seed

# ---- Stage 2: the small image we actually run ----
FROM alpine:3.20
RUN adduser -D -u 10001 app
COPY --from=build /out/ /app/
USER app
EXPOSE 9001
CMD ["/app/identity"]