# SymRDMA

SymRDMA enables transparent RDMA access to **unpinned** virtual memory. Instead of pinning application pages in NIC page tables, SymRDMA delegates address translation to the system IOMMU, detects accesses to swapped-out pages via sentinel/black-hole mappings and page versions, and transparently repairs missing pages through an in-process Server-Initiated Repair (SIR) control channel.

## Layout

| Path | Description |
| --- | --- |
| `kernel/` | `symrdma` kernel module (IOMMU mapping, MMU notifier, page-level PIN table, repair) |
| `ofed/` | Modified MLNX_OFED 5.8 driver sources (`ib_core`, `mlx5_core`, `mlx5_ib`) and `BASELINE` |
| `common/` | Shared `/dev/symrdma` ABI and detection headers |
| `userspace/` | Unified `libnprdma.so` (`LD_PRELOAD` interception, datapath, SIR control runtime, RDV) |
| `base/` | Machine-local installer (`sym build` / `install` / `env` / `uninstall`) |

## Requirements

Two hosts (`host-a` client, `host-b` server), each with:

- Intel VT-d platform with IOMMU translation enabled (`intel_iommu=on iommu.strict=1`)
- Mellanox/NVIDIA `mlx5` NIC in an isolated IOMMU group (zero enabled VFs)
- Swap space configured
- Ubuntu 20.04.6 (`5.11.0-46-generic`) and MLNX_OFED `5.8-3.0.7.0`

```bash
sudo apt update
sudo apt install -y build-essential pkg-config psmisc iproute2 initramfs-tools linux-headers-$(uname -r)
```

## Quick Start

Run steps 1–4 on **both** hosts (`base/sym` operates locally on each host).

### 1. Enable IOMMU translation

```bash
sudo sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT="\(.*\)"/GRUB_CMDLINE_LINUX_DEFAULT="\1 intel_iommu=on iommu.strict=1"/' /etc/default/grub
sudo update-grub && sudo reboot
```

### 2. Install MLNX_OFED and configure driver sources

```bash
# Install MLNX_OFED 5.8-3.0.7.0 user space and base drivers
wget https://content.mellanox.com/ofed/MLNX_OFED-5.8-3.0.7.0/MLNX_OFED_LINUX-5.8-3.0.7.0-ubuntu20.04-x86_64.tgz
tar xzf MLNX_OFED_LINUX-5.8-3.0.7.0-ubuntu20.04-x86_64.tgz
(cd MLNX_OFED_LINUX-5.8-3.0.7.0-ubuntu20.04-x86_64 && sudo ./mlnxofedinstall --force)

# Unpack and configure the matching kernel source tree (do not run make)
wget https://content.mellanox.com/ofed/MLNX_OFED-5.8-3.0.7.0/MLNX_OFED_SRC-debian-5.8-3.0.7.0.tgz
tar xzf MLNX_OFED_SRC-debian-5.8-3.0.7.0.tgz
mkdir -p ~/sym-ofed
tar xzf MLNX_OFED_SRC-5.8-3.0.7.0/SOURCES/mlnx-ofed-kernel_5.8.orig.tar.gz -C ~/sym-ofed
cd ~/sym-ofed/mlnx-ofed-kernel-5.8
./configure --kernel-version=$(uname -r) --kernel-sources=/lib/modules/$(uname -r)/build \
  $(ofed_scripts/dkms_ofed $(uname -r) /lib/modules/$(uname -r)/build get-config) \
  --with-njobs=$(nproc)
```

### 3. Build and install

```bash
# From the repository root (unprivileged)
./base/sym build ofed=~/sym-ofed/mlnx-ofed-kernel-5.8

# Pick the target mlx5 PCI BDF and install (reloads mlx5 drivers and loads symrdma)
lspci -D | grep -i mellanox
sudo SYM_HOME=$HOME/sym ./base/sym install mode=1 pci_bdf=<domain:bus:dev.fn>
```

### 4. Probe runtime environment

```bash
./base/sym env
source ~/sym/sym.env
head -8 /proc/symrdma
```

### 5. Run an application

Preload `libnprdma.so` on both peers. Control channels are established automatically in-band over the first managed RC QP.

```bash
# host-b (server)
LD_PRELOAD=$PWD/userspace/libnprdma.so NPRDMA_INTERCEPT=all \
  ib_read_bw -d "$NP_RDMA_DEV" -x "$SYM_RDMA_GID" -s 4096 -n 1000

# host-a (client)
LD_PRELOAD=$PWD/userspace/libnprdma.so NPRDMA_INTERCEPT=all \
  ib_read_bw -d "$NP_RDMA_DEV" -x "$SYM_RDMA_GID" -s 4096 -n 1000 <host-b-RDMA-IP>
```

Use `NPRDMA_INTERCEPT=flag` (default) to opt in per MR via the `NPRDMA_MR_SYMRDMA` access flag, or `NPRDMA_INTERCEPT=all` to adopt all supported MRs automatically.

## Common Options

| Option | Scope | Default | Description |
| --- | --- | --- | --- |
| `NPRDMA_INTERCEPT` | Runtime | `flag` | `flag` (opt-in via `NPRDMA_MR_SYMRDMA`) or `all` (adopt all MRs) |
| `SYMRDMA_ORDERING` | Build | `0` | `0` unordered fast path; `1` per-QP range ordering & `BEFORE`/`AFTER` hints |
| `SYMRDMA_VERSION_MIN` | Build | `8192` | Byte threshold switching from sentinel/readback checks to version checks |
| `SYMRDMA_STRONG_VERIFY` | Build | `0` | `1` enables full shadow-buffer readback comparison on small writes |
| `SYMRDMA_DEBUG_LOG` | Runtime | `0` | Verbosity level (`0`–`3`) for runtime diagnostics |

## Uninstall

```bash
sudo SYM_HOME=$HOME/sym ./base/sym uninstall --purge
```

Run `./base/sym --help` for full installer options.

## License

GPL-2.0 — see [LICENSE](LICENSE).
