# Analytics image for sandboxed data analysis (CAP-INT-089, CAP-DAT-013, CAP-DAT-014): DuckDB and
# PyArrow pinned by checksum from PyPI, openpyxl from Ubuntu 24.04. Analyses run in it with no
# network, a read-only root filesystem and an unprivileged user; DuckDB extensions are never
# downloaded.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 python3-pip python3-openpyxl \
 && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:4ebf5f60ddbd65c13e77cddb85fe4af671d31b851f125a4d002a313696af43f1 \
    https://files.pythonhosted.org/packages/aa/76/330fe16f12b7ddda0c664ba9869f3afbc8773dbe17ae750121d407dc0f37/duckdb-1.1.3-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl /tmp/wheels/
ADD --checksum=sha256:0743e503c55be0fdb5c08e7d44853da27f19dc854531c0570f9f394ec9671d54 \
    https://files.pythonhosted.org/packages/6e/f6/19360dae44200e35753c5c2889dc478154cd78e61b1f738514c9f131734d/pyarrow-18.1.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl /tmp/wheels/
RUN pip install --no-index --no-deps --break-system-packages /tmp/wheels/*.whl && rm -rf /tmp/wheels /root/.cache
USER 65534:65534
