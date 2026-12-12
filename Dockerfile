FROM rust:1.100.1-alpine3.24 AS build

RUN set -ex && \
    apk add --no-progress --no-cache \
        curl musl-dev pkgconf openssl-dev openssl-libs-static make cmake g++

WORKDIR /app
COPY Cargo.toml Cargo.lock /app/
COPY ./src /app/src
COPY ./.sqlx /app/.sqlx
COPY ./migrations /app/migrations

COPY ./auth/Cargo.toml ./auth/Cargo.lock /app/auth/
COPY ./auth/src /app/auth/src

RUN cargo build --release

FROM alpine:3.25 AS run

RUN apk add --no-progress --no-cache tzdata

ENV UID=65532
ENV GID=65532
ENV USER=nonroot
ENV GROUP=nonroot

RUN addgroup -g $GID $GROUP && \
    adduser --shell /sbin/nologin --disabled-password \
    --no-create-home --uid $UID --ingroup $GROUP $USER

WORKDIR /app/
COPY --from=build /app/target/release/machbarkeit-backend ./
COPY ./app.yaml ./
RUN chown -R $USER:$GROUP /app
USER $USER
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=3s --retries=2 \
    CMD ["wget" ,"--no-verbose" ,"--tries=1","http://localhost:3000" ,"||","exit","1"]

ENTRYPOINT ["/app/machbarkeit-backend"]
