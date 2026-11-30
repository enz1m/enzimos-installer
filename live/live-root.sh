#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Initramfs: assemble /sysroot from the medium's read-only squashfs and a RAM overlay.
# The medium stays mounted at /run/enzimos-live/media across switch-root.
set -euo pipefail
export PATH=/usr/bin
base=/run/enzimos-live
mkdir -p "$base/media" "$base/lower" "$base/rw"

mount_media() {
    local device=$1 kind options
    kind=$(blkid -p -s TYPE -o value -- "$device") || return 1
    options=ro,nodev,nosuid,noexec,uid=0,gid=0
    case $kind in
        iso9660) options+=,mode=0444,dmode=0555,overriderockperm ;;
        vfat|exfat) options+=,fmask=0333,dmask=0222 ;;
        *) return 1 ;;
    esac
    mount -t "$kind" -o "$options" -- "$device" "$base/media" || return 1
    local payload=$base/media/enzimos
    if [[ -d $payload && ! -L $payload &&
          -f $payload/live.sfs && ! -L $payload/live.sfs &&
          -f $payload/manifest.json && ! -L $payload/manifest.json &&
          -f $payload/SHA256SUMS && ! -L $payload/SHA256SUMS ]]; then
        return 0
    fi
    umount -- "$base/media" || exit 1
    return 1
}

find_media() {
    local preferred device
    preferred=$(blkid -c /dev/null -L ENZIMOS_INSTALL 2>/dev/null) || preferred=
    if [[ -n $preferred ]] && mount_media "$preferred"; then
        return 0
    fi
    while IFS= read -r device; do
        if [[ $device != "$preferred" ]] && mount_media "$device"; then
            return 0
        fi
    done < <(blkid -c /dev/null -o device)
    return 1
}

found=
for _ in $(seq 90); do
    if find_media; then
        found=1
        break
    fi
    sleep 1
    udevadm settle --timeout=5 || true
done
[[ $found ]] || { echo 'enzimOS: install medium not found' >&2; exit 1; }
mount -t squashfs -o ro,loop "$base/media/enzimos/live.sfs" "$base/lower"
mount -t tmpfs -o mode=0755,size=75% enzimos-live-rw "$base/rw"
mkdir -p "$base/rw/upper" "$base/rw/work"
mount -t overlay -o "lowerdir=$base/lower,upperdir=$base/rw/upper,workdir=$base/rw/work" enzimos-live /sysroot

if [[ -f /usr/lib/enzimos-live/overlay.tar ]]; then
    bsdtar -xpf /usr/lib/enzimos-live/overlay.tar -C /sysroot --numeric-owner
fi

# Maintenance inherited from the installed package set has no role in a RAM
# live root. In particular Snapper's ten-minute cleanup timer creates a private
# mount namespace containing an in-progress target. Keep those units masked
# only in this ephemeral overlay; installed target units are configured separately.
mkdir -p /sysroot/etc/systemd/system
for unit in \
    snapper-cleanup.service snapper-cleanup.timer \
    snapper-timeline.service snapper-timeline.timer \
    systemd-tmpfiles-clean.service systemd-tmpfiles-clean.timer \
    man-db.service man-db.timer \
    updatedb.service updatedb.timer \
    fstrim.service fstrim.timer \
    e2scrub_all.service e2scrub_all.timer \
    btrfs-scrub@.service btrfs-scrub@.timer \
    archlinux-keyring-wkd-sync.service archlinux-keyring-wkd-sync.timer \
    fwupd-refresh.service fwupd-refresh.timer \
    enzimos-archive-enroll.service \
    enzimos-history-measure.service enzimos-history-measure.timer \
    enzimos-recovery-env-publish.service \
    enzimos-update-refresh.service enzimos-update-refresh.timer; do
    ln -sfn /dev/null "/sysroot/etc/systemd/system/$unit"
done
