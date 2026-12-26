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

A record for a new driver version starts with an empty `nodeImages`.
`scripts/bump-c8s.py` only extends a record that already lists the previous
node image, so a person adds the first node image by hand, after comparing the
record with the spec the device plugin writes on a GPU worker of that image.
The deployment policy then names the new record in `cdi.input` and
`cdi.driverVersion`.

`source` describes how the record was derived. It does not change when the
record is reused for a later node image.
