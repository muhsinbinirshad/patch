# CVE-2026-99362 (NFS2ROOT) — Patch & Verify

Critical (CVSS 9.8) pre-authentication out-of-bounds write in the Linux
kernel's in-kernel NFS server (`nfsd`), in NFSv4.1+ session (`SEQUENCE`)
reply handling. The bug dates to a 2014 commit; it was fixed upstream and
backported by major distributions starting late November/early December
2026.

This repo has one script, `patch_cve_2026_99362.sh`, which:

- Detects the Linux distribution.
- Reports whether the NFS server role is active and reachable (TCP/2049).
- Can install the vendor-backported kernel fix via the distro's own
  package manager (`apt`, `dnf`/`yum`, `zypper`, or `pacman`) — only when
  explicitly asked to with `--fix`.
- Verifies locally whether the fix is actually present/active.

**By default the script only detects and verifies — it installs nothing.**
This makes it safe to run anytime, including while a patch is being
applied manually some other way, without it making unexpected changes.
Pass `--fix` to also install the vendor-backported update before
verifying.

It does **not** hand-patch or recompile kernel source (upstream commit
hashes are disputed across secondary write-ups, and the kernel security
team's own guidance is to take the next vendor stable release rather than
cherry-pick). It also does **not** reboot the machine automatically and
does **not** touch the firewall — a kernel fix is not active until reboot,
and the script tells you plainly when that's the case.

## Check status only (default, installs nothing)

```bash
curl -fsSL https://raw.githubusercontent.com/muhsinbinirshad/patch/main/patch_cve_2026_99362.sh -o /tmp/patch_cve_2026_99362.sh
bash -n /tmp/patch_cve_2026_99362.sh
sudo bash /tmp/patch_cve_2026_99362.sh
```

The middle line (`bash -n`) is a syntax check — if it prints nothing, the
download is intact.

The script prints one of three results:

- **PATCHED** — the running kernel already has the fix.
- **REBOOT REQUIRED** — a fix is installed but needs a reboot to take
  effect.
- **VULNERABLE OR UNVERIFIED** — no fix is active yet. If nothing's been
  patched yet, re-run with `--fix` (below) to install it, or patch
  manually and re-run this same command to confirm.

## Apply the fix, then verify

```bash
sudo bash /tmp/patch_cve_2026_99362.sh --fix
```

If this reports **REBOOT REQUIRED**, reboot at a safe maintenance window,
then re-run with no flags to confirm it now says **PATCHED**:

```bash
sudo reboot
# once the host is back up:
sudo bash /tmp/patch_cve_2026_99362.sh
```

## One-line alternatives

Check status only, no download saved:

```bash
curl -fsSL https://raw.githubusercontent.com/muhsinbinirshad/patch/main/patch_cve_2026_99362.sh | sudo bash
```

Download, apply the fix, and verify, in one line:

```bash
curl -fsSL https://raw.githubusercontent.com/muhsinbinirshad/patch/main/patch_cve_2026_99362.sh | sudo bash -s -- --fix
```

Piping straight into a root shell is convenient, but there's no chance to
inspect the script before it runs — prefer the two-step version above
when that matters.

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
