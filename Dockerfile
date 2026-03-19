FROM debian:stable-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential libcap2-bin ca-certificates iproute2 && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY container_app.c /app/container_app.c

RUN gcc -O2 -Wall -Wextra -std=gnu11 -pedantic /app/container_app.c -o /app/container_app && \
    setcap cap_net_raw+ep /app/container_app

# Simple wrapper to pass interface argument.
RUN printf '%s\n' \
    '#!/bin/sh' \
    'IFACE=${1:-eth0}' \
    'shift || true' \
    'exec /app/container_app "$IFACE" "$@"' \
    > /app/entrypoint.sh \
 && chmod +x /app/entrypoint.sh


ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["enp1s0f0np0"]
