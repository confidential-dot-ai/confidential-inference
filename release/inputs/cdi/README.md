# NVIDIA CDI records

One file for each NVIDIA driver version: `nvidia-<driver>.json`.

```json
{
  "driverVersion": "595.71.05",
  "toolkitVersion": "1.19.1",
  "nodeImages": ["ghcr.io/confidential-dot-ai/guests/worker@sha256:..."],
  "driverInputs": {"confosFetchGpuSha256": "sha256:..."},
  "source": "who captured it, how, and from which node image",
  "env": {"NVIDIA_VISIBLE_DEVICES": "void", "NVIDIA_CTK_LIBCUDA_DIR": "/usr/lib/x86_64-linux-gnu"},
  "mounts": [{"destination": "...", "kind": "nodeRootFile", "source": "...", "readOnly": true}]
}
```

`nodeImages` lists every node image that the record holds for. The allowlist
generator refuses a record that does not list the pinned node image.

`driverInputs.confosFetchGpuSha256` is the SHA-256 of `bin/confos-fetch-gpu` in
confidential-os-builder at the ref that C8s pins in `.github/build-pins.json`.
That script pins the NVIDIA driver and the container toolkit. When a C8s
release keeps the same ref, or a ref whose script has the same SHA-256,
`scripts/bump-c8s.py` adds the new node image to `nodeImages`.

When the driver inputs change, the old record stays as it is (it still holds
for the old node images, for rollback), and a new record covers the new driver:

1. Before the C8s bump, add a record for the new driver with an empty
   `nodeImages` and `confosFetchGpuSha256` computed at the
   confidential-os-builder ref that the new C8s release pins.
   Commit it (normally in its own pull request): the bump needs a clean
   tree. `scripts/bump-c8s.py` then leaves the old record alone; without such
   a record, or with a different hash in it, it stops and rolls the bump back.
2. Run the C8s bump from a clean tree.
3. On a GPU worker of the new node image, compare `env` and `mounts` with the
   spec the device plugin writes. Change them to the observed values if they
   differ.
4. Add the node image to `nodeImages` and add the observation (node image and
   how it was compared) to `source`.
5. Cut a framework release that contains the record. The deployment policy can
   name it in `cdi.input` and `cdi.driverVersion` only from that release on.

`source` describes how the record was derived and, for a new driver, how its
first node image was checked. It does not change when the record is reused for
a later node image.
