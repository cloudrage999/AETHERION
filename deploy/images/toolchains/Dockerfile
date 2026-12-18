# Toolchain image for isolated builds (CAP-DEV-008, CAP-DEV-011): C/C++ (GCC, CMake), Java
# (OpenJDK 21), .NET 8, Go, Python 3, Node.js with TypeScript, and Rust, all from Ubuntu 24.04
# packages. Builds run in it with no network, a read-only
# root filesystem and an unprivileged user, so dependencies must be vendored in the repository.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    build-essential cmake openjdk-21-jdk-headless dotnet-sdk-8.0 golang-go \
    python3 python3-pip python3-setuptools python3-wheel python3-pytest \
    nodejs npm node-typescript rustc cargo ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && usermod -d /tmp nobody
# The sandbox user (65534, nobody) gets a writable home: .NET's named mutexes look it up in
# /etc/passwd and fail on /nonexistent.
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
USER 65534:65534
