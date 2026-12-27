# ALE OmniSwitch AOS 8 Upgrade & ISSU Automation (`OS6360` / `OS6560` / `OS6860` / `OS6860N` / `OS6900`)

Production-hardened **Ansible + standalone Python (Paramiko)** upgrade and zero-downtime **ISSU** automation for Alcatel-Lucent Enterprise OmniSwitch **AOS 8** switches (`OS6360`, `OS6560`, `OS6860`, `OS6860N`, `OS6900`), tested on live standalone and multi-chassis Virtual Chassis stacks upgrading to **AOS 8.11R1**.

## Features

- **Dual execution modes:**
  - **Standalone Python CLI (`scripts/aos8_upgrade.py`):** Zero-Ansible Paramiko SSH + SFTP runner with full `vars/model_matrix.yml` auto-detection.
  - **Ansible playbooks (`upgrade_aos8.yml` & `upgrade_aos8_issu.yml`):** Fleet batch upgrades and hitless Virtual Chassis ISSU (`ale.aos8` collection).
- **AOS 8.10R04 / 8.11 safety gates:**
  - **Default-password lockout gate:** Blocks upgrading to `8.10R04+` / `8.11` with factory `admin`/`switch` (which AOS `8.11` expires on boot, locking out SSH).
  - **Stale `userTable11` detection & cleanup:** Detects `/flash/system/userTable11` left behind by an earlier `8.11` rollback on a pre-`8.11` switch so newly created users migrate cleanly into `8.11`.
  - **EVB & pre-8.6R2 ASA Enhanced mode gates**, free flash check (`>= 250 MB`), and U-Boot prerequisite checks across all VC chassis.
- **Automatic rollback & VC member protection:**
  - Uses `reload from working rollback-timeout 15` and waits for **all pre-upgrade VC members** to rejoin before canceling the rollback timer (`reload cancel` with `(Y/N)` + retry loop) or certifying.
  - Handles automatic 2nd reload if U-Boot activation lands the first boot back on certified.
- **Leaf-first wave planner (`scripts/plan_waves.py`):** Uses LLDP + default-gateway ARP to sort daisy-chained switches into safe upgrade waves (leaves first, parents last).
- **Diagnostics & reporting:** `scripts/collect_vc_logs.py` (Master + internal VFL Slave collector), `scripts/summarize_reports.py`, and [docs/TROUBLESHOOTING_VC.md](docs/TROUBLESHOOTING_VC.md).

## Quick Start

### 1. Install dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional (only needed if running Ansible playbooks):
ansible-galaxy collection install -r requirements-ansible.yml
```

### 2. Stage ALE firmware binaries (not included in this repo)

Download official ALE firmware packages from MyPortal and place all files for a release **flat** into `./firmware/<model_folder>/<release_with_underscore>/` matching `vars/model_matrix.yml` (the runner automatically uploads U-Boot/FPGA kits to `/flash/` and `.img` + `imgsha256sum` to `/flash/working/`; `./firmware/` is gitignored):

```text
firmware/
├── os6360/
│   └── 8.11.208_R01/
│       ├── Nosa.img
│       ├── imgsha256sum
│       └── u-boot.8.11.R01.114.tar.gz
├── os6560/
│   └── 8.11.208_R01/
│       ├── Nos.img
│       ├── imgsha256sum
│       ├── u-boot.8.10.R04.105.tar.gz
│       └── fpga_kit_9631
├── os6860/
│   └── 8.11.208_R01/
│       ├── Uos.img
│       ├── imgsha256sum
│       ├── u-boot.8.11.R01.114.tar.gz
│       └── fpga_kit_8757
├── os6860n/
│   └── 8.11.162_R01/          # (or 8.11.162_R01_ISSU for ISSU playbook)
│       ├── Uosn.img
│       └── imgsha256sum
└── OS6900_V72_C32_V48C8_C32E/ # (or OS6900X48C6_T48C6_X48C4E_T24C2_X24C2)
    └── 8.11.162_R01/          # (or 8.11.162_R01_ISSU for ISSU playbook)
        ├── Yos.img
        └── imgsha256sum
```

**External firmware directory:** If you store firmware outside the repo (e.g. `/opt/ale-firmware/` on a jump host), pass `--fw-base /opt/ale-firmware` (or `--fw-dir /exact/path`) to the Python CLI, or `-e "firmware_base_path=/opt/ale-firmware"` to Ansible.

### 3. Plan leaf-first waves (recommended for daisy-chained switches)

```bash
cp inventory.example.yml inventory.yml
export AOS_PASSWORD='your-password'
python3 scripts/plan_waves.py --inventory inventory.yml --gateway 198.51.100.1
```

### 4. Run via Standalone Python CLI (Zero Ansible)

```bash
export AOS_PASSWORD='your-password'

# Read-only pre-flight (default)
python3 scripts/aos8_upgrade.py \
  --host 198.51.100.11 --name sw-edge-01 --user netadmin --mode preflight

# Execute upgrade
python3 scripts/aos8_upgrade.py \
  --host 198.51.100.11 --name sw-edge-01 --user netadmin --mode upgrade
```

### 5. Or run via Ansible

```bash
export AOS_PASSWORD='your-password'

# Read-only pre-flight
ansible-playbook -i inventory.yml upgrade_aos8.yml --limit sw-edge-01 --tags preflight

# Standard reboot upgrade
ansible-playbook -i inventory.yml upgrade_aos8.yml --limit sw-edge-01

# Hitless Virtual Chassis ISSU (OS6900 / OS6860 / OS6860N)
ansible-playbook -i inventory.yml upgrade_aos8_issu.yml --limit sw-core-01 --tags preflight
ansible-playbook -i inventory.yml upgrade_aos8_issu.yml --limit sw-core-01
```

### 6. Batch summary & VC troubleshooting

```bash
python3 scripts/summarize_reports.py --inventory inventory.yml --reports-dir ./reports
AOS_PASSWORD='...' python3 scripts/collect_vc_logs.py --host 198.51.100.10 --name sw-core-01 --user netadmin
```

## License

MIT — see [LICENSE](LICENSE).
