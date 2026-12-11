# OFED sources shipped by this repository

The repository ships **seven complete source files**, a shared interface header, and a `BASELINE` manifest.

- `ib_core/modified/umem.c` -> `drivers/infiniband/core/umem.c`
- `ib_core/modified/ib_umem.h` -> `include/rdma/ib_umem.h`
- `mlx5_ib/modified/{mr.c,mem.c,main_ext.c,mlx5_ib.h}` ->
  `drivers/infiniband/hw/mlx5/<same name>`
- `mlx5_core/modified/main.c` → `drivers/net/ethernet/mellanox/mlx5/core/main.c`

The baseline is **the official MLNX_OFED 5.8-3.0.7.0 kernel source drop**
(the `MLNX_OFED_SRC` tarball, `mlnx-ofed-kernel_5.8.orig.tar.gz`), and the
shipped files are that drop **after its own `configure`** — the official
backport pass that adapts the sources to the baseline kernel 5.11 — **with
these SymRDMA changes**:

1. **no-pin umem** (`IB_UMEM_NOPIN`, `is_nopin`, `ib_umem_get_nopin`):
   registration neither pins pages (no GUP) nor charges `pinned_vm` nor
   dma-maps; release early-outs for a no-pin umem; `ib_umem_find_best_pgsz`
   guards the empty sg list.
2. **Bound MKeys**: `SYMRDMA_ACCESS_BOUND_MKEY` is an opt-in
   extension on top of the existing Sym access bit. The matching Sym module
   must already have an exact mapping for the current process and device.
   mlx5 uses the DMA base supplied by Sym to create a 4 KiB MTT with the
   application's exact MKey bounds. Destroying the key returns the mapping
   reference. Explicit Sym deregistration reports `EBUSY` until every bound
   key is gone. Address-space exit unmaps DMA before releasing pins. Any
   surviving MKey retains the region's IOVA reservation until hardware key
   destruction. Each region owns its IOVA reservation in the target DMA domain.

   The stock Ubuntu 5.11 kernel supports a partitioned IOVA mode for a
   dedicated mlx5 PCI function. Set `symrdma_iova_bdf=<BDF>` when
   loading the shipped mlx5_core. It constrains ordinary streaming and
   coherent DMA to 40 bits before the function starts. Load mlx5_ib with
   `bound_mkey_only=1` and SymRDMA with
   `mode=1 pci_bdf=<BDF>`. Sym allocates bound windows
   above 1 TiB within the translated IOMMU aperture. It checks for a
   singleton IOMMU group, zero enabled VFs, and no overlapping platform
   reservations. The mode targets the dedicated adapter function on this
   baseline. Unload SymRDMA before replacing the mlx5 driver modules.

   The managed registration ioctl is `SYMRDMA_IOC_REG_BOUND_MR`.
   `GET_IOVA` reports the allocated windows for testing and diagnostics.
   The native MKey tests select the ABI from the loaded module.

   libnprdma detects managed mode when registering an adopted MR. The CPU VA
   must be page-aligned and equal the verbs IOVA. The byte length may end
   within a page. Use distinct registrations for remote read and remote
   write on the same region. A remote-read facade accepts read access only.
   A remote-write facade declares local write and remote write. The
   verification version key is read-only, and the interposer uses private
   directional views for data. In `NPRDMA_INTERCEPT=flag` mode, unflagged
   registrations remain ordinary provider MRs in the same PD.

Everything else in the shipped files is the official drop's own code,
byte-for-byte as its `configure` produces it. See the repository README for
the mechanism and `BASELINE` for the digests.

Standalone VERIFY mode uses `SYMRDMA_IOC_REG_MR` without creating NIC keys.
Historical identity-layout benchmarks require the earlier driver and module
revision that implemented that layout.

## How sym uses them

`sym build ofed=<tree>` expects `<tree>` to be **the kernel source tree of the
validated deployment** — the official 5.8-3.0.7.0 drop, unpacked and run
through its own `configure` (the same two steps the repository README
prescribes). Before copying anything, the build checks the lineage anchors:
three files this project never modifies (`uverbs_cmd.c`, `qp.c`,
`umem_odp.c`, listed in `BASELINE`) must byte-match the digests recorded
there. The anchors are the post-`configure` digests of those files — `sym
build` runs on the tree after the README's configure step, so this is the
state it actually sees; `BASELINE` also records the pristine pre-configure
digests for traceability. A tree that fails the anchors is not this OFED
build, and nothing is touched — distribution source trees such as
`/usr/src/mlnx-ofed-kernel-5.8` are rejected here by design. Once the anchors
pass, the shipped inputs are copied into the tree (the pre-copy digests of
those files land in the install record for audit) and the tree is compiled
with its own `make`. The privileged `sym install` deploys the built modules, configures both mlx5
modules for managed IOVA and loads SymRDMA on the running Ubuntu kernel.

The shared `common/symrdma_mkey.h` header is copied to the mlx5 directory. Build
both modules from the same revision. A successful build does not establish hardware
bounds, DMA quiescence, device reset or compatibility with an alternate provider.

## Why whole files and not patches

The authoritative baseline exists and is reproducible: the official
`MLNX_OFED_SRC` tarball, unpacked and configured. A patch against it would
still be a diff against one specific kernel configuration — the drop's
`configure` rewrites the OFED files for the target kernel, so a
"patch" would silently claim to apply where it cannot. Shipping the
post-`configure` files with the SymRDMA changes, anchored by the digests of the
files around them, states exactly what is deployed and proves which tree it
belongs to. If the baseline release ever changes, `BASELINE` is the single
place to re-point the lineage gate at it.
