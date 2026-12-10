# syntax=docker/dockerfile:1.7
#
# serk-server（WebUI を埋め込んだもの）のコンテナイメージ。使い方は docs/server-container.md。
#
#   git archive --format=tar HEAD | docker build -t serk-server -
#
# git archive で、コミット済みのファイルだけをビルドに送る（チェックアウトに置いた DB・鍵・下書きを送らない）。
# `docker build .` でもビルドできるが、そのときは .dockerignore の許可リストだけが頼りになる。
#
# 1. build：WebUI（web/dist。serk-wasm を含む）と第三者ライセンスの一覧を作り、serk-server を release でビルドする
# 2. runtime：distroless の cc（glibc と CA 証明書だけ）に serk-server と LICENSE を置く。root では動かさない
#    （第三者ライセンスの一覧は、WebUI の /THIRD-PARTY-NOTICES.txt で配る）

ARG RUST_VERSION=1
ARG BUN_VERSION=1

FROM oven/bun:${BUN_VERSION}-debian AS bun

FROM rust:${RUST_VERSION}-bookworm AS build
WORKDIR /src

COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun

# WebUI のビルド（web/scripts/build-wasm.sh）と一覧の生成（third-party/generate.mjs）が使う道具。
# wasm-bindgen CLI は Cargo.lock の wasm-bindgen と同じ版にする
COPY Cargo.lock rust-toolchain.toml ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    set -eux; \
    rustup toolchain install; \
    wasm_bindgen_version="$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/^version = "\(.*\)"$/\1/p')"; \
    cargo install --locked wasm-bindgen-cli --version "${wasm_bindgen_version}"; \
    cargo install --locked cargo-about --version 0.9.3 --features cli

COPY web/package.json web/bun.lock web/
RUN --mount=type=cache,target=/root/.bun/install/cache \
    cd web && bun install --frozen-lockfile

COPY . .

# target はキャッシュで共有しない。別のチェックアウトの成果物を、更新時刻で最新とみなして使い回すことがあるため
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/root/.bun/install/cache \
    set -eux; \
    bun third-party/generate.mjs --profile server --out web/public/THIRD-PARTY-NOTICES.txt; \
    (cd web && bun run build); \
    cargo build --release --locked -p serk-server; \
    install -D -m 0755 target/release/serk-server /out/serk-server; \
    install -d -m 0700 /out/data

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

COPY --from=build /out/serk-server /usr/local/bin/serk-server
COPY LICENSE /usr/share/doc/serk/LICENSE
COPY --from=build --chown=nonroot:nonroot /out/data /data

# コンテナの中では、プロキシ（同じネットワークの TLS 終端）から届くように全アドレスで待ち受ける。
# serk-server は TLS を終端しないので、SERK_BEHIND_TLS_PROXY=1 は動かす側が明示して付ける
# （付けないと起動しない。平文の HTTP で外へ公開する事故を防ぐため）
ENV SERK_BIND=0.0.0.0:8080 \
    SERK_DATABASE_URL=sqlite:///data/serk.db?mode=rwc

USER nonroot
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

# serk-server は Ctrl+C（SIGINT）で、処理中の要求を終えてから止まる。docker stop の既定の SIGTERM を SIGINT にする
STOPSIGNAL SIGINT

ENTRYPOINT ["/usr/local/bin/serk-server"]
