# Image around a binary built elsewhere (cargo build --release). The
# repository's top-level Dockerfile builds from source instead.
FROM debian:trixie-slim
COPY dnsieve /usr/local/bin/dnsieve
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/dnsieve"]
CMD ["-c", "/config/config.toml"]
