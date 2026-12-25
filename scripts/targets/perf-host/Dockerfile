# Linux perf (from Ubuntu's linux-tools) and a C compiler, for the perf profile import test
# (CAP-INT-076). Run privileged so perf_event_open is allowed.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends linux-tools-generic gcc libc6-dev && rm -rf /var/lib/apt/lists/*
