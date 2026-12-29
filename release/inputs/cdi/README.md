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
   For dedicated endpoints, `scripts/render-endpoints.py` takes the record
   that lists the release's node image. A release where none does comes
   without `dedicated-endpoints.json`.

Before the release's own node image moves to the new driver, some node pools
can run it already (a pair set with `nvidiaDriver`, on a later C8s worker).
The deployment policy then keeps `cdi` for the pinned driver and lists the new
record in `additionalCdi`:

```json
"additionalCdi": [{"input": "release/inputs/cdi/nvidia-<driver>.json",
                   "driverVersion": "<driver>", "nodeImage": "<worker image@sha256:...>"}]
```

The generator checks every entry: the record must list `nodeImage` (the
worker those pools run; the pinned node image when it is absent). A
StatefulSet with the annotation `confidential.ai/nvidia-driver` (the chart's
`nvidiaDriver`) takes the record of that driver: `cdi` when it matches, else
the one `additionalCdi` entry with that `driverVersion`. Every other workload
takes `cdi`.

`source` describes how the record was derived and, for a new driver, how its
first node image was checked. It does not change when the record is reused for
a later node image.
