# Documentation toolchain image for isolated documentation builds (CAP-CQS-017): Doxygen,
# Graphviz, Sphinx and MkDocs from Ubuntu 24.04 packages, and the Structurizr CLI (C4 models as
# code, exported to Graphviz) pinned by checksum. Builds run in it with no network, a read-only
# root filesystem and an unprivileged user.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends doxygen graphviz python3-sphinx mkdocs \
    default-jre-headless unzip \
 && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:f5365a463fc44d539ed19bec00c48ba1e1ecda0ccfd1ba40d2e7472d264eb79a \
    https://github.com/structurizr/cli/releases/download/v2025.11.09/structurizr-cli.zip /tmp/structurizr-cli.zip
RUN mkdir -p /opt/structurizr && unzip -q /tmp/structurizr-cli.zip -d /opt/structurizr && rm /tmp/structurizr-cli.zip \
 && chmod +x /opt/structurizr/structurizr.sh && ln -s /opt/structurizr/structurizr.sh /usr/local/bin/structurizr
USER 65534:65534
