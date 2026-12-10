# strfry at a pinned upstream commit, with the pq-policy write-policy plugin.
#
# Build from the repository root (the plugin is built from rust/):
#   docker build -f relay/strfry/Dockerfile -t nostr-pq-strfry .
# Run on localhost only (kind 10203 must not reach public relays):
#   docker run --rm -p 127.0.0.1:7779:7777 nostr-pq-strfry

ARG STRFRY_COMMIT=4cd3cf64850caf47dda46c2a2abbbf3525a64d10

# The plugin, as a static musl binary.
FROM rust:1.100-alpine AS policy
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY rust/ ./
RUN cargo build --release --locked --bin pq-policy

# strfry, built as upstream's own Dockerfile does.
FROM alpine:3.18.3 AS strfry
ARG STRFRY_COMMIT
RUN apk add --no-cache linux-headers git g++ make perl pkgconfig libtool ca-certificates \
    libressl-dev zlib-dev lmdb-dev flatbuffers-dev libsecp256k1-dev zstd-dev
WORKDIR /build
RUN git clone https://github.com/hoytech/strfry.git . && git checkout "$STRFRY_COMMIT" \
    && git submodule update --init && make setup-golpe && make -j4

FROM alpine:3.18.3
RUN apk add --no-cache lmdb flatbuffers libsecp256k1 libb2 zstd libressl \
    && adduser -D -h /app strfry
WORKDIR /app
COPY --from=strfry /build/strfry /app/strfry
COPY --from=policy /src/target/release/pq-policy /app/pq-policy
COPY relay/strfry/strfry.conf /app/strfry.conf
RUN mkdir -p /app/strfry-db /app/state && chown -R strfry:strfry /app
USER strfry
EXPOSE 7777
ENTRYPOINT ["/app/strfry", "--config=/app/strfry.conf"]
CMD ["relay"]
