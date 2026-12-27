# syntax=docker/dockerfile:1
FROM rust:1.85.1-slim-bookworm@sha256:9f841bbe9e7d8e37ceb96ed907265a3a0df7f44e3737d0b100e7907a679acb36
# Keep layers few: the managed rootless daemon may use full-copy VFS snapshots.
RUN --mount=type=secret,id=proxy_ca,required=true \
    apt-get -o Acquire::https::CaInfo=/run/secrets/proxy_ca update && \
    apt-get -o Acquire::https::CaInfo=/run/secrets/proxy_ca install -y --no-install-recommends \
      curl gawk jq git procps && \
    rm -rf /var/lib/apt/lists/* && \
    curl --cacert /run/secrets/proxy_ca -fL https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq-linux-amd64 -o /usr/local/bin/jq && \
    echo '5942c9b0934e510ee61eb3e30273f1b3fe2590df93933a93d7c58b81d19c8ff5  /usr/local/bin/jq' | sha256sum -c - && \
    chmod +x /usr/local/bin/jq && \
    useradd --uid 1000 --create-home --shell /bin/bash agent && \
    # The checkout mounted at /repo belongs to the runner's user, not agent.
    # The CLI asks git whether the personal settings file is in the working
    # tree, and git refuses a repository another user owns.
    git config --system --add safe.directory /repo
WORKDIR /build
COPY native/devtools .
# secret-filter comes from its Git repository.
RUN --mount=type=secret,id=proxy_ca,required=true \
    CARGO_HTTP_CAINFO=/run/secrets/proxy_ca cargo build --release --locked && \
    cp target/release/agent-guard-devtools /usr/local/bin/ && \
    rm -rf /build/target /usr/local/cargo/registry /usr/local/cargo/git
WORKDIR /repo
USER agent
