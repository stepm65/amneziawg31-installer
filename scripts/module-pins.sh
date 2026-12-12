# shellcheck disable=SC2034  # read by the scripts that source this file
# The pinned AmneziaWG 3.1 kernel module and tools (sourced by prepare-awg31.sh, module-update.sh and
# the weekly checks; 1.1: one place for the versions).
# 3.1.20261113-02 (1.1.0): rejects negative <r>/<rc>/<rd> sizes and I1–I5 packets over 65535 bytes in
# total, and builds on Ubuntu 7.0 kernels with the setup_udp_tunnel_sock backport (the PR #265 patch the
# installer applied before is no longer needed). Same protocol and keys as 3.1.20260812.
KERNEL_COMMIT=63ed35de3d3f135b17e8eae0b84949e7700303be
EXPECTED_VERSION=3.1.20261113-02
TOOLS_TAG=v3.1.20260812
