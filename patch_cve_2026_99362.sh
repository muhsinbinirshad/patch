#!/usr/bin/env bash
#
# CVE-2026-99362 ("NFS2ROOT") patch + verify.
#
# What this is: a critical (CVSS 9.8) out-of-bounds write in the Linux
# kernel's in-kernel NFS server (nfsd), in NFSv4.1+ SEQUENCE reply
# handling. Fixed upstream in stable kernels 5.10.275, 5.15.226, 6.1.193,
# 6.6.163, 6.12.117, 6.18.61, 7.3.2 (and mainline 7.4-rc1), with vendor
# backports shipping to most distros since late Nov/early Dec 2026.
#
# What this script does NOT do: hand-patch or recompile kernel source.
# Secondary write-ups disagree on the exact upstream commit hash, and the
# kernel security team's own guidance is to take the next stable release,
# not cherry-pick. So this script drives each distro's own package
# manager to pull its vendor-backported fix, then verifies locally.
#
# By default this ONLY detects and verifies - it installs nothing. Pass
# --fix to also install the vendor-backported kernel update before
# verifying. Either way, it does NOT reboot the machine and does NOT
# touch the firewall. A kernel fix is not active until reboot - the
# script tells you clearly when that's the case; rebooting a live
# server is your call to make.
#
# Usage:
#   sudo ./patch_cve_2026_99362.sh [--fix] [--help]
#
#   (no flags)   Detect, report exposure, and verify patch status only.
#                Installs nothing. Safe to run anytime, repeatedly.
#   --fix        Also install the vendor-backported kernel fix via the
#                distro's package manager before verifying.
#
set -uo pipefail

CVE_ID="CVE-2026-99362"
LOG="/var/log/${CVE_ID,,}-patch.log"
FIX=false

for arg in "${@:-}"; do
  case "$arg" in
    --fix) FIX=true ;;
    --help|-h)
      sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    "") ;;
    *) echo "Unknown argument: $arg" >&2; exit 64 ;;
  esac
done

log() { printf '%s %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$*" | tee -a "$LOG"; }
die() { log "FATAL: $*"; exit 1; }

[[ "${EUID:-$(id -u)}" -eq 0 ]] || die "must be run as root"

detect_os() {
  [[ -r /etc/os-release ]] || die "cannot read /etc/os-release"
  . /etc/os-release
  DISTRO_ID="${ID:-unknown}"
  DISTRO_LIKE="${ID_LIKE:-}"
  local hay="${DISTRO_ID} ${DISTRO_LIKE}"
  case "$hay" in
    *debian*|*ubuntu*) FAMILY=debian ;;
    *suse*)            FAMILY=suse ;;
    *rhel*|*fedora*|*centos*|*rocky*|*almalinux*|*amzn*|*ol*|*oracle*) FAMILY=rhel ;;
    *arch*)            FAMILY=arch ;;
    *)                 FAMILY=unknown ;;
  esac
  if command -v rpm >/dev/null 2>&1; then PKG_BACKEND=rpm
  elif command -v dpkg >/dev/null 2>&1; then PKG_BACKEND=dpkg
  else PKG_BACKEND=unknown
  fi
}

report_exposure() {
  local active=no listening=no
  if systemctl is-active --quiet nfs-server 2>/dev/null || systemctl is-active --quiet nfs-kernel-server 2>/dev/null; then
    active=yes
  fi
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE '[:.]2049$' && listening=yes
  elif command -v netstat >/dev/null 2>&1; then
    netstat -ltn 2>/dev/null | awk '{print $4}' | grep -qE '[:.]2049$' && listening=yes
  fi
  log "NFS server service active: $active"
  log "TCP/2049 listening: $listening"
}

patch_debian() {
  command -v apt-get >/dev/null 2>&1 || die "apt-get not found"
  log "Refreshing package lists..."
  DEBIAN_FRONTEND=noninteractive apt-get update -y 2>&1 | tee -a "$LOG"

  local metas
  metas="$(dpkg --get-selections 'linux-image-*' 2>/dev/null | awk '$2=="install"{print $1}' | grep -vE 'linux-image-[0-9]')"
  metas+=$'\n'"$(dpkg --get-selections 'linux-headers-*' 2>/dev/null | awk '$2=="install"{print $1}' | grep -vE 'linux-headers-[0-9]')"
  metas="$(printf '%s\n' "$metas" | sed '/^$/d' | sort -u)"

  if [[ -n "$metas" ]]; then
    log "Upgrading installed kernel meta-package(s): $(printf '%s' "$metas" | tr '\n' ' ')"
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade $metas 2>&1 | tee -a "$LOG"
  else
    log "No kernel meta-package installed; attempting an in-place upgrade of linux-image-$(uname -r)."
    DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "linux-image-$(uname -r)" 2>&1 | tee -a "$LOG"
  fi
}

patch_rhel() {
  local mgr=dnf
  command -v dnf >/dev/null 2>&1 || mgr=yum
  log "Package manager: $mgr"

  log "Checking for an advisory scoped to $CVE_ID..."
  { "$mgr" updateinfo list --cve "$CVE_ID" 2>/dev/null; "$mgr" updateinfo list --cves "$CVE_ID" 2>/dev/null; } | tee -a "$LOG"

  log "Attempting a $CVE_ID-scoped update (best effort; a harmless no-op if unsupported)..."
  "$mgr" update --cve "$CVE_ID" -y 2>&1 | tee -a "$LOG"
  "$mgr" update --cves "$CVE_ID" -y 2>&1 | tee -a "$LOG"

  log "Also applying a general kernel package update as a safety net..."
  "$mgr" update -y 'kernel*' 2>&1 | tee -a "$LOG"
}

patch_suse() {
  command -v zypper >/dev/null 2>&1 || die "zypper not found"
  log "Refreshing repositories..."
  zypper --non-interactive refresh 2>&1 | tee -a "$LOG"

  log "Checking zypper for a patch scoped to $CVE_ID..."
  zypper --non-interactive search -s --cve "$CVE_ID" 2>&1 | tee -a "$LOG"

  log "Attempting a $CVE_ID-scoped patch (best effort)..."
  zypper --non-interactive patch "--cve=$CVE_ID" 2>&1 | tee -a "$LOG"

  log "Also applying a general kernel package update as a safety net..."
  zypper --non-interactive update -y 'kernel*' 2>&1 | tee -a "$LOG"
}

patch_arch() {
  command -v pacman >/dev/null 2>&1 || die "pacman not found"
  log "Updating Arch kernel package(s)..."
  pacman -Sy --noconfirm linux 2>&1 | tee -a "$LOG"
}

rpm_running_kernel_pkg() {
  rpm -qf "/boot/vmlinuz-$(uname -r)" --qf '%{NAME}\n' 2>/dev/null | head -n1
}

verify() {
  local patched=unknown pending=unknown

  case "$PKG_BACKEND" in
    rpm)
      local pkg; pkg="$(rpm_running_kernel_pkg)"
      if [[ -n "$pkg" ]]; then
        if rpm -q --changelog "${pkg}-$(uname -r)" 2>/dev/null | grep -qi "$CVE_ID"; then
          patched=yes
        else
          patched=no
        fi
        local latest="${pkg}-$(uname -r)" newest
        newest="$(rpm -q "$pkg" 2>/dev/null | sort -V | tail -n1)"
        [[ -n "$newest" && "$newest" != "$latest" ]] && pending=yes || pending=no
      fi
      ;;
    dpkg)
      if apt-get changelog "linux-image-$(uname -r)" 2>/dev/null | grep -qi "$CVE_ID"; then
        patched=yes
      else
        patched=no
      fi
      [[ -f /var/run/reboot-required ]] && pending=yes || pending=no
      ;;
  esac

  log "----- Verification -----"
  log "Running kernel: $(uname -r)"
  log "Running kernel's own package changelog references ${CVE_ID}: $patched"
  log "Newer kernel package installed but not yet booted into: $pending"

  if [[ "$patched" == yes ]]; then
    log "RESULT: PATCHED - the currently running kernel is already the fixed build."
    return 0
  elif [[ "$pending" == yes ]]; then
    log "RESULT: REBOOT REQUIRED - a newer kernel package is installed but not active yet. The fix is NOT effective until this host reboots."
    return 2
  else
    log "RESULT: VULNERABLE OR UNVERIFIED - no newer kernel was installed and nothing confirms the fix is present. Either no vendor build is published yet for this distro/release, or local verification couldn't confirm it (e.g. apt changelog lookup needs internet access). Check your distro's security tracker for $CVE_ID."
    return 1
  fi
}

main() {
  local mode="verify-only"
  $FIX && mode="fix"
  log "=== $CVE_ID (NFS2ROOT) run starting (mode=$mode) ==="
  detect_os
  log "Detected distro: ID=$DISTRO_ID ID_LIKE=${DISTRO_LIKE:-none} family=$FAMILY pkg_backend=$PKG_BACKEND"
  report_exposure
  log "Kernel before: $(uname -r)"

  if $FIX; then
    case "$FAMILY" in
      debian) patch_debian ;;
      rhel)   patch_rhel ;;
      suse)   patch_suse ;;
      arch)   patch_arch ;;
      *) log "Unrecognized distro family ($DISTRO_ID) - no automated patch path for --fix. Update the kernel manually via your vendor." ;;
    esac
  fi

  verify
  local verdict=$?

  if [[ $verdict -eq 2 ]]; then
    log "Next step: reboot this host at a safe maintenance window, then re-run this script to confirm PATCHED status."
  elif [[ $verdict -eq 1 ]] && ! $FIX; then
    log "Not patched yet. Re-run with --fix to install the vendor kernel update, or patch manually and re-run (no flags) to verify."
  fi

  log "=== Run finished (exit=$verdict). Full log: $LOG ==="
  exit "$verdict"
}

main
