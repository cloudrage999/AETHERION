# Test target for the NFS provider: NFS-Ganesha (user-space NFS server, NFSv3 and v4) with
# the VFS backend exporting /export, plus rpcbind for NFSv3's MOUNT protocol.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nfs-ganesha nfs-ganesha-vfs rpcbind \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /export/data /run/rpcbind /var/run/ganesha /var/lib/nfs/ganesha
COPY ganesha.conf /etc/ganesha/ganesha.conf
CMD ["sh", "-c", "mkdir -p /var/run/ganesha && rpcbind -w && exec ganesha.nfsd -F -L /dev/stdout -f /etc/ganesha/ganesha.conf"]
