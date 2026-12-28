FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src src
# Linked statically, so the final image is the binary and nothing else. TLS
# roots are compiled in.
RUN cargo build --release --locked

FROM scratch
COPY --from=build /app/target/release/things-cloud-mcp /things-cloud-mcp
USER 65532:65532
ENTRYPOINT ["/things-cloud-mcp"]
