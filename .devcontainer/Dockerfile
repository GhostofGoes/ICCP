# prek registers the Git hooks in the Git configuration, which needs Git 2.54
# or later in the container. This image has it.
FROM mcr.microsoft.com/devcontainers/base:ubuntu24.04@sha256:88171bb581e19bbb45db77a16a3a5475e2f9ddce025b044c2e5a69a6a1e24fa1

# Optional CA certificates, for a network that inspects TLS. Git ignores them.
COPY *.crt /usr/local/share/ca-certificates/

# The TLS library (aws-lc-rs) needs a C compiler and CMake. CI also tests the
# musl targets. The noninteractive frontend skips the capture prompt of tshark.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        musl-tools \
        tshark \
    && update-ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# prek and uv use their own root certificates by default. With these settings
# they read the system store, which holds the optional certificates. prek gets
# uv from one source, and it does not try its list of mirrors if that fails.
ENV PREK_SYSTEM_CERTS=true \
    UV_SYSTEM_CERTS=true \
    PREK_UV_SOURCE=pypi

# The Rust build output goes to a volume (see devcontainer.json), not to
# target/ in the workspace. The host and the container then keep separate
# output, and `cargo clean` can remove the folder inside the volume.
ENV CARGO_TARGET_DIR=/cargo-target/build
