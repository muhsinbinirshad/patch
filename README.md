# CVE-2026-99362 (NFS2ROOT) — Patch & Verify

Critical (CVSS 9.8) pre-authentication out-of-bounds write in the Linux
kernel's in-kernel NFS server (`nfsd`), in NFSv4.1+ session (`SEQUENCE`)
reply handling. The bug dates to a 2014 commit; it was fixed upstream and
backported by major distributions starting late November/early December
2026.

This repo has one script, `patch_cve_2026_99362.sh`, which:

- Detects the Linux distribution.
- Reports whether the NFS server role is active and reachable (TCP/2049).
- Installs the vendor-backported kernel fix via the distro's own package
  manager (`apt`, `dnf`/`yum`, `zypper`, or `pacman`).
- Verifies locally whether the fix is actually present/active.

It does **not** hand-patch or recompile kernel source (upstream commit
hashes are disputed across secondary write-ups, and the kernel security
team's own guidance is to take the next vendor stable release rather than
cherry-pick). It also does **not** reboot the machine automatically and
does **not** touch the firewall — a kernel fix is not active until reboot,
and the script tells you plainly when that's the case.

## Run this on the affected server, as root

```bash
curl -fsSL https://raw.githubusercontent.com/muhsinbinirshad/patch/main/patch_cve_2026_99362.sh -o /tmp/patch_cve_2026_99362.sh
bash -n /tmp/patch_cve_2026_99362.sh
sudo bash /tmp/patch_cve_2026_99362.sh
```

The middle line (`bash -n`) is a syntax check — if it prints nothing, the
download is intact.

The script prints one of three results:

- **PATCHED** — the running kernel already has the fix.
- **REBOOT REQUIRED** — the fix was installed but needs a reboot to take
  effect. This is the normal and expected result on a first run.
- **VULNERABLE OR UNVERIFIED** — no vendor fix is available yet for this
  distro/release, or it couldn't be confirmed locally.

## If it says REBOOT REQUIRED

Reboot at a safe maintenance window, then re-run with `--verify-only` to
confirm:

```bash
sudo reboot
# once the host is back up:
sudo bash /tmp/patch_cve_2026_99362.sh --verify-only
```

## One-line alternative

If a single command is preferred over the three above:

```bash
curl -fsSL https://raw.githubusercontent.com/muhsinbinirshad/patch/main/patch_cve_2026_99362.sh | sudo bash
```

This pipes the script straight into a root shell without saving it first.
Convenient, but there's no chance to inspect it before it runs — prefer
the three-step version above when that matters.

## Supported distros

| Family | Patch | Local verification |
|---|---|---|
| Debian / Ubuntu | yes (`apt`) | yes (kernel changelog + reboot-required flag) |
| RHEL / CentOS / Rocky / AlmaLinux / Amazon Linux | yes (`dnf`/`yum`) | yes (RPM changelog) |
| SUSE / openSUSE | yes (`zypper`) | yes (RPM changelog) |
| Arch Linux | yes (`pacman`) | not automated — check manually |

## Logs

Every run appends to `/var/log/cve-2026-99362-patch.log` on the host it
ran on.

## Scope and limits

- This installs the distro's own backported kernel security update — it
  does not build or apply a custom kernel patch.
- A host with no vendor fix published yet will correctly report
  **VULNERABLE OR UNVERIFIED**; check that distro's security tracker for
  `CVE-2026-99362` directly.
- Not a substitute for reviewing the script before running it with root
  privileges on a production system.
