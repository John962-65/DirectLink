FROM rust:1.88-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /build
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release --offline

FROM scratch
COPY --from=build /build/target/release/directlink-mux /directlink-mux
USER 65532:65532
ENTRYPOINT ["/directlink-mux"]
