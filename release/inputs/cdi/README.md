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
`scripts/bump-c8s.py` adds the new node image to `nodeImages`. Otherwise it
stops, and a person derives the record again.

A record for a new driver version starts with an empty `nodeImages`. On the
C8s bump that changes the driver, `scripts/bump-c8s.py` leaves the old record
as it is when a record for the new driver inputs exists, and stops when none
does. A person then adds the first node image by hand:

1. Recompute `confosFetchGpuSha256` at the confidential-os-builder ref that
   the C8s release pins, and update `driverInputs` if it differs.
2. Compare `env` and `mounts` with the spec the device plugin writes on a GPU
   worker of that node image. Change them to the observed values if they
   differ.
3. Add the node image to `nodeImages` and add the observation (node image and
   how it was compared) to `source`.
4. Cut a framework release that contains the record. The deployment policy can
   name it in `cdi.input` and `cdi.driverVersion` only from that release on.

`source` describes how the record was derived and, for a new driver, how its
first node image was checked. It does not change when the record is reused for
a later node image.
