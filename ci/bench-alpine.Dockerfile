# syntax=docker/dockerfile:1.7
# Alpine 3.24 static-musl benchmark image for atpd-project/honk-box (mirrors Alpine VM soft-router).

FROM ubuntu:24.04 AS singbox-builder
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
ARG SINGBOX_REPO=https://github.com/debiansid/sing-box.git
ARG SINGBOX_REF=testing-ebpf
ARG SINGBOX_COMMIT=""
ARG INCLUDE_GVISOR=false
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/*
RUN echo "Building sing-box ${SINGBOX_REF} (${SINGBOX_COMMIT})" \
    && git clone --depth 1 --branch "${SINGBOX_REF}" "${SINGBOX_REPO}" /src/sing-box \
    && go_ver="$(awk '$1 == "go" { print $2; exit }' /src/sing-box/go.mod)" \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o /tmp/go.tar.gz \
        "https://go.dev/dl/go${go_ver}.linux-amd64.tar.gz" \
    && tar -xzf /tmp/go.tar.gz -C /usr/local \
    && export PATH="/usr/local/go/bin:${PATH}" \
    && cd /src/sing-box \
    && rev="$(git rev-parse --short HEAD)" \
    && tags="$(cat release/DEFAULT_BUILD_TAGS_OTHERS),with_ebpf" \
    && if [ "${INCLUDE_GVISOR}" = "true" ]; then tags="${tags},with_gvisor"; fi \
    && ldflags_shared="$(cat release/LDFLAGS)" \
    && mkdir -p /out \
    && CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath \
        -tags "${tags}" \
        -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=${SINGBOX_REF}-${rev}' ${ldflags_shared} -s -w -buildid=" \
        -o /out/sing-box ./cmd/sing-box \
    && printf '%s\n' "${SINGBOX_REF}-${rev}" > /out/singbox.rev

FROM docker.io/library/alpine:3.24 AS concord-builder
ARG RUST_STABLE=1.100.0
ARG CONCORD_REPO=https://github.com/concord-net/concord.git
ARG CONCORD_REF=main
ARG CONCORD_COMMIT=""
RUN apk add --no-cache \
    bash binutils build-base ca-certificates clang-dev cmake curl git llvm-dev llvm-libunwind-static perl pkgconfig
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    LIBCLANG_PATH=/usr/lib \
    RUSTC_WRAPPER=/usr/local/bin/musl-host-rustc \
    CARGO_TERM_COLOR=never \
    CARGO_INCREMENTAL=0 \
    PATH="/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
RUN curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 \
        "https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-musl/rustup-init" \
        -o /tmp/rustup-init \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain "${RUST_STABLE}" \
    && rm -f /tmp/rustup-init \
    && printf '%s\n' \
        '#!/bin/sh' \
        'rustc=$1' \
        'shift' \
        'has_target=0' \
        'has_crate=0' \
        'for arg in "$@"; do' \
        '    case "$arg" in' \
        '        --target|--target=*) has_target=1 ;;' \
        '        --crate-name) has_crate=1 ;;' \
        '    esac' \
        'done' \
        'if [ "$has_crate" = 1 ] && [ "$has_target" = 0 ]; then' \
        '    exec "$rustc" "$@" -C target-feature=-crt-static' \
        'fi' \
        'exec "$rustc" "$@"' \
        > /usr/local/bin/musl-host-rustc \
    && chmod 0755 /usr/local/bin/musl-host-rustc
RUN echo "Building concord ${CONCORD_REF} (${CONCORD_COMMIT})" \
    && git clone --depth 1 --branch "${CONCORD_REF}" "${CONCORD_REPO}" /src/concord \
    && cd /src/concord \
    && rev="$(git rev-parse --short HEAD)" \
    && cargo build --release --locked --target x86_64-unknown-linux-musl -p concord-desktop --bin concord --features jemalloc \
    && mkdir -p /out \
    && cp target/x86_64-unknown-linux-musl/release/concord /out/concord \
    && strip /out/concord || true \
    && chmod 0755 /out/concord \
    && printf '%s\n' "${CONCORD_REF}-${rev}" > /out/concord.rev

FROM ubuntu:24.04 AS tools-fetcher
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
ARG BPFTOOL_VERSION=7.5.0
ARG BPFTOOL_SHA256=6b81db78c797e63f13e644ceb2064e5236afaf904bbaaa367785170819768f0a
ARG BPF_LINKER_VERSION=0.11.0
ARG BPF_LINKER_SHA256=10f62ba9ab7e544d538370552660efcb4f1a19153d5752bbf0f6b51f3bada450
ARG SHOES_TAG=v0.4.9
ARG MEOW_TAG=v0.31.0
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl dpkg zstd \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /out /tmp/shoes-root \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o /tmp/bpftool.tgz \
        "https://github.com/libbpf/bpftool/releases/download/v${BPFTOOL_VERSION}/bpftool-v${BPFTOOL_VERSION}-amd64.tar.gz" \
    && echo "${BPFTOOL_SHA256}  /tmp/bpftool.tgz" | sha256sum -c - \
    && tar -xzf /tmp/bpftool.tgz -C /out bpftool \
    && chmod 0755 /out/bpftool \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o /tmp/bpf-linker.tar.zst \
        "https://github.com/aya-rs/bpf-linker/releases/download/v${BPF_LINKER_VERSION}/bpf-linker-x86_64-unknown-linux-musl.tar.zst" \
    && echo "${BPF_LINKER_SHA256}  /tmp/bpf-linker.tar.zst" | sha256sum -c - \
    && zstd -dc /tmp/bpf-linker.tar.zst | tar -xf - -C /out \
    && chmod 0755 /out/bpf-linker \
    && shoes_ver="${SHOES_TAG#v}" \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o /tmp/shoes.deb \
        "https://github.com/atpd-project/shoes/releases/download/${SHOES_TAG}/shoes_${shoes_ver}_amd64.deb" \
    && dpkg-deb -x /tmp/shoes.deb /tmp/shoes-root \
    && cp "$(find /tmp/shoes-root -type f -name shoes -executable | head -n 1)" /out/shoes \
    && chmod 0755 /out/shoes \
    && mkdir -p /tmp/meow-root \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o /tmp/meow.tar.gz \
        "https://github.com/meow-rs/meow-rs/releases/download/${MEOW_TAG}/meow-${MEOW_TAG}-x86_64-unknown-linux-musl.tar.gz" \
    && tar -xzf /tmp/meow.tar.gz -C /tmp/meow-root \
    && cp "$(find /tmp/meow-root -type f -name meow -executable | head -n 1)" /out/meow \
    && chmod 0755 /out/meow

FROM docker.io/library/alpine:3.24
ARG RUST_STABLE=1.100.0
ARG RUST_EBPF=nightly-2026-10-20

RUN apk add --no-cache \
    bash \
    binutils \
    build-base \
    ca-certificates \
    clang-dev \
    cmake \
    coreutils \
    curl \
    git \
    grep \
    iproute2 \
    iperf3 \
    kmod \
    llvm-dev \
    llvm-libunwind-static \
    nginx \
    nftables \
    openssl \
    perl \
    pkgconfig \
    procps \
    python3 \
    py3-matplotlib \
    py3-pillow \
    strace \
    util-linux \
    wrk \
    zstd

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    LIBCLANG_PATH=/usr/lib \
    RUSTC_WRAPPER=/usr/local/bin/musl-host-rustc \
    CARGO_TERM_COLOR=never \
    PATH="/usr/local/cargo/bin:/opt/bench/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

RUN curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 \
        "https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-musl/rustup-init" \
        -o /tmp/rustup-init \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain "${RUST_STABLE}" --component rustfmt,clippy \
    && rm -f /tmp/rustup-init \
    && rustup toolchain install "${RUST_EBPF}" --profile minimal --component rust-src,llvm-tools \
    && chmod -R a+rX "${RUSTUP_HOME}" "${CARGO_HOME}"

RUN printf '%s\n' \
        '#!/bin/sh' \
        'rustc=$1' \
        'shift' \
        'has_target=0' \
        'has_crate=0' \
        'for arg in "$@"; do' \
        '    case "$arg" in' \
        '        --target|--target=*) has_target=1 ;;' \
        '        --crate-name) has_crate=1 ;;' \
        '    esac' \
        'done' \
        'if [ "$has_crate" = 1 ] && [ "$has_target" = 0 ]; then' \
        '    exec "$rustc" "$@" -C target-feature=-crt-static' \
        'fi' \
        'exec "$rustc" "$@"' \
        > /usr/local/bin/musl-host-rustc \
    && chmod 0755 /usr/local/bin/musl-host-rustc

COPY --from=tools-fetcher /out/bpftool /usr/local/sbin/bpftool
COPY --from=tools-fetcher /out/bpf-linker /usr/local/cargo/bin/bpf-linker
COPY --from=tools-fetcher /out/shoes /opt/bench/bin/shoes
COPY --from=tools-fetcher /out/meow /opt/bench/bin/meow
COPY --from=singbox-builder /out/sing-box /opt/bench/bin/sing-box
COPY --from=singbox-builder /out/singbox.rev /opt/bench/singbox.rev
COPY --from=concord-builder /out/concord /opt/bench/bin/concord
COPY --from=concord-builder /out/concord.rev /opt/bench/concord.rev

RUN python3 - <<'PY'
import hashlib, json, subprocess
from pathlib import Path

def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def cmd(args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip().splitlines()[0]

manifest = {
    "distro": "alpine-3.24-musl",
    "rustc_stable": cmd(["rustc", "--version"]),
    "bpf_linker": cmd(["bpf-linker", "--version"]),
    "bpftool": cmd(["bpftool", "version"]),
    "shoes": {"version": cmd(["/opt/bench/bin/shoes", "--version"]), "sha256": sha256("/opt/bench/bin/shoes")},
    "meow": {"version": cmd(["/opt/bench/bin/meow", "-v"]), "sha256": sha256("/opt/bench/bin/meow")},
    "sing_box": {
        "rev": Path("/opt/bench/singbox.rev").read_text().strip(),
        "version": cmd(["/opt/bench/bin/sing-box", "version"]),
        "sha256": sha256("/opt/bench/bin/sing-box"),
    },
    "concord": {
        "rev": Path("/opt/bench/concord.rev").read_text().strip(),
        "sha256": sha256("/opt/bench/bin/concord"),
    },
}
Path("/opt/bench/manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
print(json.dumps(manifest, indent=2))
PY

RUN (wrk --version || true) \
    && iperf3 --version | head -n 1 \
    && nft --version \
    && python3 -c "import matplotlib, PIL"

LABEL org.opencontainers.image.source="https://github.com/atpd-project/honk-box" \
      org.opencontainers.image.description="Alpine 3.24 static-musl benchmark environment for honk"
