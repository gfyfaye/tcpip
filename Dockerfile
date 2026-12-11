FROM ubuntu:22.04

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    gdb \
    iproute2 \
    iputils-ping \
    tcpdump \
    net-tools \
    netcat-openbsd \
    python3 \
    && rm -rf /var/lib/apt/lists/*

# load helper functions (build_run, client) in every shell
RUN echo '[ -f /work/script.sh ] && source /work/script.sh' >> /root/.bashrc

WORKDIR /work
