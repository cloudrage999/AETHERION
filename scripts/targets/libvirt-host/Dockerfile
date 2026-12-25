# Test target for the libvirt provider: libvirtd with the QEMU driver. Without /dev/kvm QEMU
# runs guests with TCG (software emulation), which is slow but a real hypervisor. libvirtd
# listens on TCP 16509 without authentication; publish it on 127.0.0.1 only (test use).
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libvirt-daemon-system qemu-system-x86 qemu-utils dnsmasq-base iptables nftables \
 && rm -rf /var/lib/apt/lists/* \
 && printf 'listen_tls = 0\nlisten_tcp = 1\nlisten_addr = "0.0.0.0"\nauth_tcp = "none"\n' >> /etc/libvirt/libvirtd.conf \
 && printf 'user = "root"\ngroup = "root"\ndynamic_ownership = 0\nremember_owner = 0\nsecurity_driver = "none"\n' >> /etc/libvirt/qemu.conf
CMD ["sh", "-c", "mkdir -p /run/libvirt && virtlogd -d && exec libvirtd --listen"]
