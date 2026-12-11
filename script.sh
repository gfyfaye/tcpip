# helper functions for running the stack + load test inside the `tcpip` container
#
# Terminal 1 — build and run the stack (creates tap0, stays in foreground):
#   build_run
#
# Terminal 2 — bring up tap0, give the kernel side 10.0.0.1, run the client:
#   client            # default connection count
#   client 1000       # N connections

build_run() {
    cmake --build /tmp/build && /tmp/build/tap_reader
}

client() {
    ip link set tap0 up;
    ip addr add 10.0.0.1/24 dev tap0;
    ulimit -n 4096 &&
    python3 /work/client/thousands.py "$@"
}