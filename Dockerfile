# Static musl build, then an image with nothing but the binary.
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY assets assets
COPY config.example.toml ./
RUN cargo build --release --locked --bin dnsieve

FROM scratch
COPY --from=build /src/target/release/dnsieve /dnsieve
USER 65534:65534
EXPOSE 53/udp 53/tcp 8053/tcp
ENTRYPOINT ["/dnsieve"]
CMD ["-c", "/config/config.toml"]
