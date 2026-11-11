#!/bin/sh
# =============================================================================
# acl-setup.sh - LSFTP storage directory hardening (PDF p45 requirement)
#
# Idempotent; safe to run on every container start. Ensures:
#   1. $LSFTP_STORAGE_ROOT (default /data/storage) exists
#   2. owned by lsftp:lsftp (chown only possible when running as root; the
#      image already pre-owns the directory for the non-root case)
#   3. mode 700 - only the service user can enter/read/write
#   4. if setfacl is available, demonstrates explicit User/Group/Mask ACL
#      entries (PDF p45): u:lsftp:rwx,g:lsftp:rwx,m::rwx
#      ACL failure (e.g. filesystem without ACL support) is tolerated and
#      never blocks startup.
#
# Security note (PDF p45 discussion question): a read-only container root
# filesystem + non-root user + mode-700 storage directory is a lightweight
# alternative to chroot: the process can only write inside the explicitly
# mounted storage volume, cannot modify system binaries, and no other local
# user can traverse the storage tree.
# =============================================================================
set -u

STORAGE_DIR="${LSFTP_STORAGE_ROOT:-/data/storage}"
RUN_USER="lsftp"
RUN_GROUP="lsftp"

log() { printf '[acl-setup] %s\n' "$1"; }

# 1. Ensure the directory exists (best effort on a read-only root fs).
if [ ! -d "$STORAGE_DIR" ]; then
    if mkdir -p "$STORAGE_DIR" 2>/dev/null; then
        log "Created $STORAGE_DIR"
    else
        log "WARNING: cannot create $STORAGE_DIR (read-only filesystem?)"
    fi
fi

# 2. Ownership: only root may chown; as non-root the image must already have
#    set the correct owner (Dockerfile.server does chown at build time).
if [ "$(id -u)" = "0" ]; then
    if chown "$RUN_USER:$RUN_GROUP" "$STORAGE_DIR" 2>/dev/null; then
        log "Ownership set to $RUN_USER:$RUN_GROUP"
    else
        log "WARNING: chown failed"
    fi
else
    log "Running as non-root (uid $(id -u)); relying on image pre-set ownership."
fi

# 3. Mode 700 (works when we are the owner or root).
if chmod 700 "$STORAGE_DIR" 2>/dev/null; then
    log "Mode set to 700 on $STORAGE_DIR"
else
    log "WARNING: chmod 700 failed (not owner?)"
fi

# 4. ACL demonstration: User / Group / Mask entries (PDF p45).
if command -v setfacl >/dev/null 2>&1; then
    if setfacl -m "u:${RUN_USER}:rwx,g:${RUN_GROUP}:rwx,m::rwx" "$STORAGE_DIR" 2>/dev/null; then
        log "ACL applied: u:${RUN_USER}:rwx,g:${RUN_GROUP}:rwx,m::rwx"
    else
        log "setfacl failed (filesystem may lack ACL support); continuing."
    fi
else
    log "setfacl not available; skipping ACL demo (mode 700 + non-root still enforced)."
fi

# Final state report.
ls -ld "$STORAGE_DIR"
if command -v getfacl >/dev/null 2>&1; then
    getfacl "$STORAGE_DIR" 2>/dev/null || log "getfacl unavailable for this filesystem."
fi

# Never block application startup because of the ACL demo.
exit 0