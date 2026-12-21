# Node-owned read-only host datasets

This backend exposes an already mounted filesystem subdirectory to an approved
personal Mac VZ sandbox. It does not transfer host mount credentials to the guest.
Existing JuiceFS CE profiles keep their original mount and disk behavior.

Create an owner-managed public storage profile with `meta_url` equal to
`host-readonly://<profile-id>`, `read_only: true`, and an empty `secret_ref`. The
public profile contains no host path. Use a new sandbox ID; host and CE disk
layouts cannot be converted in place or mixed within one sandbox.

The node takes `--host-storage /absolute/private/policy.json`. This is a JSON
object keyed by the exact public profile ID:

```json
{
  "sample-dataset": {
    "project": "demo",
    "owner": "EXACT_SSO_SUBJECT",
    "mount_root": "/Volumes/datasets",
    "subdir": "clean",
    "device": 123,
    "root_inode": 1,
    "inode": 456
  }
}
```

Replace the identity numbers with `stat` values from the mounted filesystem and
approved subdirectory. The file must be owned by the node user, mode 0600, in a
private directory, with no symlink components. The source must be a real mount
whose device differs from its parent, and all pinned device/inode values must
match. A normal local directory left after unmount is rejected.

Sandbox mounts must be required and read-only under `/data/`, with the exact
approved owner and project, `runtime: mac-vz`, and `trusted_lab: false`. Only
explicit virtiofs shares are configured; hardware read-only and guest mount
identity/read-only checks both apply. The private Lima home must not contain
`_config/default.yaml` or `_config/override.yaml`, which could add ambient shares.

When the node detects removed or changed approval, a missing host mount, revoked
access, stale control policy, or failed health, it stops the owned VM to remove
its virtiofs device. Normal node shutdown or replacement also stops these VMs;
coordinate node deployments with sandbox lifecycle operations. Guest unmount
alone is not sufficient revocation.

The source checks and VZ opening the source by path are not atomic. An unmount
or replacement between the device/inode check and the VZ open can only be
detected by a subsequent check. Stop every affected VM before unmounting,
replacing, or switching the host source; do not rely on these checks as an
atomic binding of the validated filesystem to the share.

An unresponsive macFUSE filesystem can block synchronous `EvalSymlinks` or
`Stat` calls in reconciliation. Shutdown is not guaranteed within a bounded
time while those calls are blocked. An abrupt node-agent process kill can also
leave the VM running. There is no independent watchdog in this implementation;
deployments requiring revocation despite an agent crash or stall need an
independent supervisor that stops that node's owned VMs.

Live acceptance must verify real file content, root write rejection, workspace
persistence over stop/start, and strict outbound network denial. Unit tests do
not replace testing macFUSE and Apple Virtualization together on the node.
