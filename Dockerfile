# s2s: sing-box (sbctl) + WireGuard over the sing-box TUN, as a gateway container.
ARG SINGBOX_IMAGE=ghcr.io/sagernet/sing-box:latest
FROM ${SINGBOX_IMAGE} AS singbox

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl iproute2 nftables wireguard-tools python3 procps \
 && rm -rf /var/lib/apt/lists/* \
 # /proc/sys is read-only in containers: let wg-quick skip the sysctl when
 # docker-compose already set src_valid_mark=1
 && sed -i 's#cmd sysctl -q net.ipv4.conf.all.src_valid_mark=1#{ [[ $(sysctl -n net.ipv4.conf.all.src_valid_mark) == 1 ]] || cmd sysctl -q net.ipv4.conf.all.src_valid_mark=1; }#' /usr/bin/wg-quick \
 && grep -q 'sysctl -n net.ipv4.conf.all.src_valid_mark' /usr/bin/wg-quick

# official static sing-box binary from the upstream image
COPY --from=singbox /usr/local/bin/sing-box /usr/local/bin/sing-box

COPY sbctl.py         /usr/local/bin/sbctl
COPY wg_over_v2ray.py /usr/local/bin/wg_over_v2ray
COPY prepare_wg.py    /usr/local/bin/prepare_wg
COPY entrypoint.sh    /usr/local/bin/entrypoint.sh
COPY s2s              /usr/local/bin/s2s
RUN chmod 755 /usr/local/bin/sbctl /usr/local/bin/wg_over_v2ray /usr/local/bin/prepare_wg \
              /usr/local/bin/entrypoint.sh /usr/local/bin/s2s \
 && sing-box version

ENV SBCTL_HOME=/data/sbctl
VOLUME /data
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
