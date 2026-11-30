FROM terrapin-artifacts/openssh-server:9.5p1

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    python3 xvfb x11vnc \
    && rm -rf /var/lib/apt/lists/*

COPY lab/vnc/probe.py /opt/vnc-probe.py
