# AOS 8 Virtual Chassis & 8.11 Troubleshooting Runbook

Use this procedure whenever an AOS 8 Virtual Chassis (`OS6900` / `OS6860` / `OS6860N` / `OS6560` / `OS6360`) fails an upgrade, locks out SSH, loses a chassis, or hits a VC/ISSU error.

## 1. Collect read-only logs from Master + every Slave

```bash
AOS_PASSWORD='...' python3 scripts/collect_vc_logs.py \
  --host 198.51.100.10 --name sw-core-01 --user netadmin \
  --since "12/27/2026 00:00:00"
```

Saves under `./reports/<hostname>_logs/`:
- `unit_master.txt`: `show system`, `show virtual-chassis topology`, `show virtual-chassis vf-link`, `show hardware-info`, `show running-directory`, `ls /flash`, `ls /flash/pmd`, and `show log swlog timestamp ...`
- `unit_<slot>.txt`: jumps to each Slave via internal VC IP **`127.10.<slot>.65`** and collects `show hardware-info`, `show microcode`, `ls /flash`, `ls /flash/pmd`, and `show log swlog`.

## 2. Check these root causes first

1. **AOS 8.10R04 / 8.11 factory `admin`/`switch` lockout:**
   - Upgrading a switch that only has default `admin`/`switch` causes AOS `8.11` to reject SSH with `WARNING: Your password has expired... passwd: applet not found`.
   - **Fix:** Wait for the rollback timer to return the switch to its certified image, create a non-default read-write user (`user netadmin password <strong-pw> read-write all`), and re-run the upgrade as that user.
2. **Stale `/flash/system/userTable11` after rollback:**
   - When an `8.8`/`8.10` switch boots `8.11` and rolls back, `8.11` leaves `/flash/system/userTable11` on flash. Creating a user while back on `8.8`/`8.10` writes to `userTable8`/`userTable10`, **not** `userTable11`.
   - **Fix:** Delete `/flash/system/userTable11` before re-booting `8.11` (or pass `--clean-stale-usertable` to `scripts/aos8_upgrade.py`) so `8.11` migrates the updated user table.
3. **Per-chassis U-Boot / FPGA mismatch** in `show hardware-info`:
   - Classic cause of VC split/reboot loops on OS6360 (e.g., Chassis 1 on `8.11.114.R01`, Chassis 2+ on older U-Boot).
   - **Fix:** Run `update uboot cmm all file /flash/u-boot.8.11.R01.114.tar.gz` so every chassis matches.
4. **UBIFS / NAND errors (`CRAOS8X-57081`):**
   - Search `swlog` for `UBIFS.*(recovery|error|corrupt)` — resolved by updating U-Boot to `8.11.R01.114` on OS6360.
5. **VFL ring health:**
   - In `show virtual-chassis vf-link`, every chassis in a 3+ chassis VC must have **>= 2 Up VFLs** before ISSU.
6. **VC split / takeover / ISSU lock:**
   - Search `swlog` for `slot split status`, `triggering a Virtual Chassis Takeover`, `ISSU active`, or `would split`.
7. **Crash dumps / PMDs & leftover temp files:**
   - Inspect `ls /flash/pmd` and `ls /flash` for duplicate `u-boot*.tar.gz` or stale `issu*` directories.

## 3. ALE TAC bundle (if escalating)

Run `show tech-support eng complete` to package tech-support + all `swlog` files into a TAR archive.

## 4. Safety rules

- Never cancel a rollback timer or run `copy running certified` on a partial VC stack. Wait for all pre-upgrade members to rejoin; if any stay out, leave the rollback timer active so the VC rolls back automatically.
- Do not attempt `write memory flash-synchro` while `Running configuration : CERTIFIED` (AOS blocks writes in certified mode after a rollback).
- On `Marvell>>` bootloader recovery for OS6360 (no EMP/MGMT port), use console + FAT32 USB drive (`printenv`, `help`, `usb start`).
