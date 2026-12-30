{{- define "confidential-inference.name" -}}
confidential-inference
{{- end }}

{{- define "confidential-inference.labels" -}}
app.kubernetes.io/part-of: {{ include "confidential-inference.name" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
confidential.ai/environment: {{ .Values.environment | quote }}
{{- end }}

{{- define "confidential-inference.selector" -}}
app.kubernetes.io/part-of: {{ include "confidential-inference.name" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- /* Selector for the headless telemetry scrape Services. It omits
app.kubernetes.io/part-of on purpose: a workload rolled as a slot Deployment
(zero-error roll) has its part-of rewritten to the slot name (ci-<name>-<slot>),
so a part-of selector would match no pods after the first slot roll and the
scrape target would silently go empty. component is unique per workload in the
release, so it keeps matching across slots. Do not use this for a Deployment or
StatefulSet .spec.selector (that selector is immutable and must match the pod
labels, part-of included). */}}
{{- define "confidential-inference.scrapeSelector" -}}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- /* The gateway Deployment and its allowlist entry: `gateway`, or
`gateway-<slot>` with gateway.slot. The C8s operator names the Deployment's
route Service c8s-<Deployment>. */}}
{{- define "confidential-inference.gatewayDeployment" -}}
gateway{{ with .Values.gateway.slot }}-{{ . }}{{ end }}
{{- end }}

{{- /* The router Deployment and its allowlist entry: `sglang-router`, or
`sglang-router-<slot>` with router.slot. */}}
{{- define "confidential-inference.routerDeployment" -}}
sglang-router{{ with .Values.router.slot }}-{{ . }}{{ end }}
{{- end }}

{{- /* The headless router Service. The gateway accepts `sglang-router` or a
       `router-` name here. */}}
{{- define "confidential-inference.routerService" -}}
router-headless
{{- end }}

{{/* The router's Kubernetes client files: token, CA and kubeconfig. */}}
{{- define "confidential-inference.routerKubernetesDirectory" -}}/mnt/c8s-data/kubernetes{{- end }}

{{/* An IPv4 address as an integer. */}}
{{- define "confidential-inference.ipv4Integer" -}}
{{- $octets := splitList "." . -}}
{{- add (mul (atoi (index $octets 0)) 16777216) (mul (atoi (index $octets 1)) 65536) (mul (atoi (index $octets 2)) 256) (atoi (index $octets 3)) -}}
{{- end }}

{{/*
"true" when the IPv4 address `.address` is in the IPv4 range `.cidr`
(a.b.c.d/n), else "false".
*/}}
{{- define "confidential-inference.ipv4InRange" -}}
{{- $parts := splitList "/" .cidr -}}
{{- $size := 1 -}}
{{- range until (sub 32 (atoi (index $parts 1)) | int) }}{{ $size = mul $size 2 }}{{ end -}}
{{- $address := include "confidential-inference.ipv4Integer" .address | int64 -}}
{{- $network := include "confidential-inference.ipv4Integer" (index $parts 0) | int64 -}}
{{- eq (div $address $size) (div $network $size) -}}
{{- end }}

{{/*
The node selector of the gateway, the telemetry collector and the staging
validation client: the labels of scheduling.gatewayNodeSelector, or else the
node scheduling.gatewayNodeName.
*/}}
{{- define "confidential-inference.gatewayNodeSelector" -}}
{{- with .Values.scheduling.gatewayNodeSelector -}}
{{- toYaml . -}}
{{- else -}}
kubernetes.io/hostname: {{ .Values.scheduling.gatewayNodeName | quote }}
{{- end -}}
{{- end }}

{{/*
The distinct inference nodes, as a JSON list.
*/}}
{{- define "confidential-inference.inferenceNodeNames" -}}
{{- $names := .Values.scheduling.inferenceNodeNames | default list -}}
{{- if $names -}}
{{- $names | uniq | toJson -}}
{{- else -}}
{{- list .Values.scheduling.inferenceNodeName | toJson -}}
{{- end -}}
{{- end }}

{{/*
The model files that the worker checks, as a sorted JSON list of PATH=SHA256.
expectedFileList, when set, replaces the expectedFiles map: a later values
layer cannot remove a key of a map, but it replaces a list.
*/}}
{{- define "confidential-inference.expectedFiles" -}}
{{- $verification := .Values.inference.model.mountVerification -}}
{{- $files := list -}}
{{- if $verification.expectedFileList -}}
{{- range $verification.expectedFileList -}}
{{- $files = append $files (printf "%s=%s" .path .sha256) -}}
{{- end -}}
{{- else -}}
{{- range $name, $digest := $verification.expectedFiles -}}
{{- $files = append $files (printf "%s=%s" $name $digest) -}}
{{- end -}}
{{- end -}}
{{- $files | sortAlpha | toJson -}}
{{- end }}

{{/*
wait-for-model's root-hash argument. With mountVerification.check root, the
gate checks that the C8s verity mapping under the model mount has the
release-pinned root hash (verityRootHash) and does not hash every byte:
dm-verity checks every read against that root. It needs the C8s model volume,
so a download (a plain cache, no verity mapping) does not render. With check
bytes (the default) the gate hashes every byte and this is empty.
*/}}
{{- define "confidential-inference.verityRootArgument" -}}
{{- $verification := .Values.inference.model.mountVerification -}}
{{- if eq ($verification.check | default "bytes") "root" -}}
{{- if .Values.inference.model.download.enabled -}}
{{- fail "inference.model.mountVerification.check root needs the C8s model volume, not inference.model.download" -}}
{{- end -}}
{{- if not $verification.verityRootHash -}}
{{- fail "inference.model.mountVerification.check root needs verityRootHash" -}}
{{- end -}}
{{- printf "--expected-verity-root=%s" $verification.verityRootHash -}}
{{- end -}}
{{- end }}

{{/* Apply source-controlled workload changes to the same chart used for release generation and deployment. */}}
{{- define "confidential-inference.applyWorkloadOverrides" -}}
{{- $root := .root -}}
{{- $aliases := .aliases | default dict -}}
{{- range $fragment := splitList "\n---\n" .body -}}
{{- $document := fromYaml $fragment -}}
{{- if hasKey $document "Error" -}}{{- fail (get $document "Error") -}}{{- end -}}
{{- if hasKey $document "kind" -}}
{{- $key := printf "%s/%s" $document.kind (get $aliases $document.metadata.name | default $document.metadata.name) -}}
{{- if and $root.Values.workloadOverridesEnabled (hasKey $root.Values.workloadOverrides $key) -}}
{{- $override := fromYaml (tpl (toYaml (get $root.Values.workloadOverrides $key)) $root) -}}
{{- if hasKey $override "Error" -}}{{- fail (get $override "Error") -}}{{- end -}}
{{- $podOverride := dig "spec" "template" "spec" (dict) $override -}}
{{- if hasKey $podOverride "containers" -}}
{{- $containers := list -}}
{{- $known := dict -}}
{{- range $container := $document.spec.template.spec.containers -}}
{{- $_ := set $known $container.name true -}}
{{- $merged := deepCopy $container -}}
{{- range $change := $podOverride.containers -}}
{{- if eq $change.name $container.name -}}{{- $merged = mergeOverwrite $merged $change -}}{{- end -}}
{{- end -}}
{{- $containers = append $containers $merged -}}
{{- end -}}
{{- range $change := $podOverride.containers -}}
{{- if not (hasKey $known $change.name) -}}{{- fail (printf "unknown container override %s in %s" $change.name $key) -}}{{- end -}}
{{- end -}}
{{- $_ := set $podOverride "containers" $containers -}}
{{- end -}}
{{- $document = mergeOverwrite (deepCopy $document) $override -}}
{{- /* A Deployment strategy is a union: an override replaces it whole, so a
Recreate override drops the chart's rollingUpdate. */ -}}
{{- with dig "spec" "strategy" nil $override -}}
{{- $_ := set $document.spec "strategy" . -}}
{{- end -}}
{{- end }}
---
{{ toYaml $document }}
{{ end -}}
{{ end -}}
{{- end -}}

{{/* Egress to the Trust Authority, which runs as its own VM outside the cluster. From C8s
v0.99.29 the pod ruleset admits this port only to C8s's own platform roles, such
as the injected credential clients, but on any address outside the cluster
ranges, and the clients attest the Trust Authority they reach. c8s.ta.cidrs names the
Trust Authority address; the schema refuses an empty list, which would open the port to
every address. */}}
{{- define "confidential-inference.taEgress" -}}
{{- $ta := .Values.c8s.ta -}}
{{- if and .Release.IsUpgrade (has "192.0.2.1/32" $ta.cidrs) }}
{{- fail "c8s.ta.cidrs still contains the documentation placeholder 192.0.2.1/32; pass the live cluster's Trust Authority CIDR on helm upgrade" }}
{{- end }}
- ports:
    - {protocol: TCP, port: {{ $ta.port }}}
  to:
    {{- range $ta.cidrs }}
    - ipBlock: {cidr: {{ . | quote }}}
    {{- end }}
{{- end }}

{{/* Model download (inference.model.download). From C8s v0.99.29 the worker mounts
its models disk read-only, so a worker that does not read a C8s model volume
downloads the model at each start into an emptyDir. The worker places a
default-medium emptyDir under /var/lib/kubelet, on its encrypted scratch disk
(serial confai-scratch), and the node classifies that mount as encrypted
storage. fetch-model checks every byte against the manifest, whose SHA-256 the
release pins (mountVerification), and wait-for-model checks every byte again
on a read-only mount of the same volume before the server starts.

The C8s worker grants a pod its allowlist exits only once all its main
containers run, so the download runs in the main container that verifies the
model, not in an init container. The volume outlives a container restart, so
fetch-model keeps the files that already match. */}}
{{- define "confidential-inference.modelDownloadDirectory" -}}/mnt/c8s-data/model-download{{- end }}
{{- define "confidential-inference.modelManifestDirectory" -}}/mnt/c8s-data/model-manifest{{- end }}
{{- define "confidential-inference.kernelCacheManifestDirectory" -}}/mnt/c8s-data/kernel-cache-manifest{{- end }}

{{/* The pair's prefill workers in launch order, as a JSON array: the one
inference.pair.prefill, or the list inference.pair.prefills (a plan with
several prefill workers). Each carries `name`, sglang-pair's name for it and
its port name ("prefill" alone, "prefill<i>" for several), and `where`, its
values path for error messages. */}}
{{- define "confidential-inference.pairPrefills" -}}
{{- $pair := .Values.inference.pair -}}
{{- $many := $pair.prefills | default list -}}
{{- if and $many $pair.prefill -}}
{{- fail "inference.pair sets both prefill and prefills: a recipe renders one of them (scripts/recipe-values.py)" -}}
{{- end -}}
{{- $found := list -}}
{{- range $index, $worker := $many -}}
{{- $name := ternary "prefill" (printf "prefill%d" $index) (eq (len $many) 1) -}}
{{- $found = append $found (merge (dict "name" $name "where" (printf "inference.pair.prefills[%d]" $index)) $worker) -}}
{{- end -}}
{{- if $pair.prefill -}}
{{- $found = append $found (merge (dict "name" "prefill" "where" "inference.pair.prefill") $pair.prefill) -}}
{{- end -}}
{{- toJson $found -}}
{{- end }}

{{/* Set .inference.pair to its merge with the pair of .pool, an
inference.additionalPairPools entry. A pool's prefill or prefills replaces the
inherited one, whichever of the two that is. A pool without its own
pdRouter.attestedWorkloadPrefix gets the inherited one with its name. */}}
{{- define "confidential-inference.mergePoolPair" -}}
{{- $own := .pool.pair | default dict -}}
{{- $merged := mergeOverwrite (deepCopy .inference.pair) (deepCopy $own) -}}
{{- if $own.prefills -}}
{{- $_ := unset $merged "prefill" -}}
{{- else if $own.prefill -}}
{{- $_ := unset $merged "prefills" -}}
{{- end -}}
{{- if and .pool.name (not (hasKey ($own.pdRouter | default dict) "attestedWorkloadPrefix")) -}}
{{- $_ := set $merged.pdRouter "attestedWorkloadPrefix" (printf "%s-%s" $merged.pdRouter.attestedWorkloadPrefix .pool.name) -}}
{{- end -}}
{{- $_ := set .inference "pair" $merged -}}
{{- end }}

{{/* inference.additionalPairPools with each pool's pairSets expanded, as a JSON
array: every list entry is one pair set, rendered as its own StatefulSet, PD
routers, Service and NetworkPolicies, named after the set. A pool without
pairSets is one set of its own name. A set takes the pool's model,
servedModelName and engineImage, and the pool's pair merged with its own
`pair`; it sets its own replicas, and may set its own placement (poolSelector
and nodePools, Cloud node pool names; either replaces both of the pool's) and
nvidiaDriver (the guest driver of its nodes: the seed key and the CDI record
of the set). `pairSetOf`
names the pool, so the sets of one pool may share a served model name. Every
template reads the pools through this helper, never the value directly. */}}
{{- define "confidential-inference.additionalPairPools" -}}
{{- $found := list -}}
{{- $poolNames := dict -}}
{{- range $pool := .Values.inference.additionalPairPools | default list -}}
{{- if hasKey $poolNames $pool.name -}}
{{- fail (printf "duplicate inference.additionalPairPools entry name %q" $pool.name) -}}
{{- end -}}
{{- $_ := set $poolNames $pool.name true -}}
{{- $sets := list (omit $pool "pairSets") -}}
{{- if $pool.pairSets -}}
{{- if hasKey $pool "replicas" -}}
{{- fail (printf "inference.additionalPairPools entry %q sets both replicas and pairSets: each set has its own replicas" $pool.name) -}}
{{- end -}}
{{- $sets = list -}}
{{- range $set := $pool.pairSets -}}
{{- $entry := deepCopy (omit $pool "pairSets") -}}
{{- /* A set with a placement of its own does not inherit the pool's. */ -}}
{{- if or (hasKey $set "poolSelector") (hasKey $set "nodePools") -}}
{{- $entry = omit $entry "poolSelector" "nodePools" -}}
{{- end -}}
{{- range $key := list "name" "replicas" "poolSelector" "nodePools" "nvidiaDriver" -}}
{{- if hasKey $set $key }}{{ $_ := set $entry $key (deepCopy (get $set $key)) }}{{ end -}}
{{- end -}}
{{- /* A set may run another engine image or model volume of the same model
       (a canary): its model merges over the pool's, as a pool's does over
       inference.model. */ -}}
{{- with $set.engineImage }}{{ $_ := set $entry "engineImage" . }}{{ end -}}
{{- with $set.model }}{{ $_ := set $entry "model" (mergeOverwrite (deepCopy ($pool.model | default dict)) (deepCopy .)) }}{{ end -}}
{{- $_ := set $entry "pairSetOf" $pool.name -}}
{{- $pair := mergeOverwrite (deepCopy ($pool.pair | default dict)) (deepCopy ($set.pair | default dict)) -}}
{{- /* A set's prefill or prefills replaces the pool's, whichever that is. */ -}}
{{- if ($set.pair | default dict).prefills }}{{ $_ := unset $pair "prefill" }}{{ else if ($set.pair | default dict).prefill }}{{ $_ := unset $pair "prefills" }}{{ end -}}
{{- /* A PD router prefix that the pool names is the pool's set's; another set
       without its own gets it with the set's name, so no two sets share PD
       router names (and allowlist entries). */ -}}
{{- $poolPrefix := dig "pdRouter" "attestedWorkloadPrefix" "" ($pool.pair | default dict) -}}
{{- if and $poolPrefix (ne $set.name $pool.name) (not (dig "pdRouter" "attestedWorkloadPrefix" "" ($set.pair | default dict))) -}}
{{- $_ := set $pair "pdRouter" (merge (dict "attestedWorkloadPrefix" (printf "%s-%s" $poolPrefix $set.name)) $pair.pdRouter) -}}
{{- end -}}
{{- $_ := set $entry "pair" $pair -}}
{{- $sets = append $sets $entry -}}
{{- end -}}
{{- end -}}
{{- range $entry := $sets -}}
{{- with $entry.nvidiaDriver -}}
{{- $_ := set $entry "pair" (merge (dict "nvidiaDriver" .) ($entry.pair | default dict)) -}}
{{- end -}}
{{- $found = append $found $entry -}}
{{- end -}}
{{- end -}}
{{- toJson $found -}}
{{- end }}

{{/* The primary pair pool and every configured additional one, as a JSON array:
the `suffix` of its object names, its `replicas`, and the `name`, `role` and
`port` of each of its `workers`. */}}
{{- define "confidential-inference.pairPools" -}}
{{- $found := list -}}
{{- range $pool := prepend (include "confidential-inference.additionalPairPools" . | fromJsonArray) (dict "replicas" .Values.inference.replicas "servedModelName" (.Values.inference.servedModelName | default "")) -}}
{{- $suffix := "" -}}
{{- with $pool.name }}{{ $suffix = printf "-%s" . }}{{ end -}}
{{- $inference := dict "pair" $.Values.inference.pair -}}
{{- include "confidential-inference.mergePoolPair" (dict "inference" $inference "pool" $pool) -}}
{{- $workers := list -}}
{{- range include "confidential-inference.pairPrefills" (dict "Values" (dict "inference" $inference)) | fromJsonArray -}}
{{- $workers = append $workers (dict "name" .name "role" "prefill" "port" (int .port)) -}}
{{- end -}}
{{- $workers = append $workers (dict "name" "decode" "role" "decode" "port" (int $inference.pair.decode.port)) -}}
{{- $model := $pool.servedModelName | default (dig "model" "name" $.Values.inference.model.name $pool) -}}
{{- $found = append $found (dict "suffix" $suffix "replicas" (int $pool.replicas) "workers" $workers "model" $model "router" $inference.pair.pdRouter.attestedWorkloadPrefix) -}}
{{- end -}}
{{- toJson $found -}}
{{- end }}

{{/* Check the download values; return the SHA-256 of the manifest. */}}
{{- define "confidential-inference.modelDownloadManifestSha256" -}}
{{- $download := .Values.inference.model.download -}}
{{- if not $download.hosts -}}
{{- fail "inference.model.download.hosts needs the model source address: the C8s worker admits egress only to an allowlist exit" -}}
{{- end -}}
{{- if not $download.manifest -}}
{{- fail "inference.model.download.manifest is required" -}}
{{- end -}}
{{- $metadata := .Values.inference.model.mountVerification.revisionMetadata -}}
{{- $pin := "" -}}
{{- range $file := include "confidential-inference.expectedFiles" . | fromJsonArray -}}
{{- if hasPrefix (printf "%s=" $metadata) $file -}}
{{- $pin = regexReplaceAll "^.*=" $file "" -}}
{{- end -}}
{{- end -}}
{{- if ne $pin (sha256sum $download.manifest) -}}
{{- fail "inference.model.download.manifest does not match the pinned SHA-256 of mountVerification.revisionMetadata" -}}
{{- end -}}
{{- $pin -}}
{{- end }}

{{/* The command of the container that verifies the model: download, then
exec the argv in the container args (wait-for-model). A stop during the
download stops fetch-model at once.

With more than one model source (the distinct endpoints of
inference.model.download.hosts, in order), fetch-model tries each in turn
until one gives every byte of the manifest: a cache in the cluster first, the
model server last. fetch-model keeps the files that already match, so a later
source fetches only what an earlier one did not give. No source is trusted:
fetch-model and wait-for-model check every byte against the pinned manifest. */}}
{{- define "confidential-inference.modelDownloadCommand" -}}
{{- $endpoints := include "confidential-inference.modelDownloadEndpoints" . | fromJsonArray -}}
{{- $arguments := printf "fetch --path=%s --manifest=%s/manifest.json --manifest-sha256=%s --revision-metadata=%s" (include "confidential-inference.modelDownloadDirectory" .) (include "confidential-inference.modelManifestDirectory" .) (include "confidential-inference.modelDownloadManifestSha256" .) .Values.inference.model.mountVerification.revisionMetadata -}}
{{- if eq (len $endpoints) 1 -}}
{{- $fetch := printf "/usr/local/bin/fetch-model --endpoint=%s %s" (first $endpoints) $arguments -}}
{{- list "/bin/sh" "-c" (printf "trap 'kill $f 2>/dev/null; wait $f; exit 143' TERM INT; %s & f=$!; wait $f || exit $?; trap - TERM INT; exec \"$@\"" $fetch) "sh" | toJson -}}
{{- else -}}
{{- $fetch := printf "/usr/local/bin/fetch-model --endpoint=$e %s" $arguments -}}
{{- list "/bin/sh" "-c" (printf "trap 'kill $f 2>/dev/null; wait $f; exit 143' TERM INT; for e in %s; do %s & f=$!; if wait $f; then f=; break; fi; echo \"fetch-model: $e failed; the next model source\" >&2; done; [ -z \"$f\" ] || exit 1; trap - TERM INT; exec \"$@\"" (join " " $endpoints) $fetch) "sh" | toJson -}}
{{- end -}}
{{- end }}

{{/* The port of the model server and of the allowlist exits: download.port,
or the scheme's default (443 for https, 80 for http). */}}
{{- define "confidential-inference.modelDownloadPort" -}}
{{- $download := .Values.inference.model.download -}}
{{- $scheme := $download.scheme | default "https" -}}
{{- if not (has $scheme (list "https" "http")) -}}
{{- fail "inference.model.download.scheme must be https or http" -}}
{{- end -}}
{{- if gt (int ($download.port | default 0)) 0 -}}
{{- int $download.port -}}
{{- else -}}
{{- eq $scheme "http" | ternary 80 443 -}}
{{- end -}}
{{- end }}

{{/* The fetch-model endpoints: one per distinct source of
inference.model.download.hosts, in order. A host may set its own `scheme` and
`port` (for example a plain HTTP mirror on port 80 in the site, in front of an
https model server on 443); a host without them takes download.scheme and
download.port (or the scheme's default port). Each address is one allowlist
exit on its host's port (the policy item's egress `ports`). Plain http is
allowed: fetch-model checks every byte against the pinned byte manifest, and
the weights are public. */}}
{{- define "confidential-inference.modelDownloadEndpoints" -}}
{{- include "confidential-inference.sourceEndpoints" (dict "root" . "hosts" .Values.inference.model.download.hosts) -}}
{{- end }}

{{/* The fetch-model endpoints of a list of model sources (dict root, hosts),
one per distinct source, in order; each host as in modelDownloadEndpoints. */}}
{{- define "confidential-inference.sourceEndpoints" -}}
{{- $root := .root -}}
{{- $endpoints := list -}}
{{- range .hosts -}}
{{- $scheme := include "confidential-inference.modelDownloadHostScheme" (dict "root" $root "host" .) -}}
{{- $port := include "confidential-inference.modelDownloadHostPort" (dict "root" $root "host" .) -}}
{{- $endpoint := printf "%s://%s" $scheme .serverName -}}
{{- if ne $port (eq $scheme "http" | ternary "80" "443") -}}
{{- $endpoint = printf "%s:%s" $endpoint $port -}}
{{- end -}}
{{- if not (has $endpoint $endpoints) -}}
{{- $endpoints = append $endpoints $endpoint -}}
{{- end -}}
{{- end -}}
{{- toJson $endpoints -}}
{{- end }}

{{/* The scheme of one download host (dict root, host): its own, or download.scheme. */}}
{{- define "confidential-inference.modelDownloadHostScheme" -}}
{{- $scheme := .host.scheme | default (.root.Values.inference.model.download.scheme | default "https") -}}
{{- if not (has $scheme (list "https" "http")) -}}
{{- fail "inference.model.download.hosts[].scheme must be https or http" -}}
{{- end -}}
{{- $scheme -}}
{{- end }}

{{/* The port of one download host (dict root, host): its own, download.port, or the default of its scheme. */}}
{{- define "confidential-inference.modelDownloadHostPort" -}}
{{- if gt (int (.host.port | default 0)) 0 -}}
{{- int .host.port -}}
{{- else if .host.scheme -}}
{{- eq .host.scheme "http" | ternary 80 443 -}}
{{- else -}}
{{- include "confidential-inference.modelDownloadPort" .root -}}
{{- end -}}
{{- end }}

{{/* The distinct ports of the download hosts, in order, as a JSON list. */}}
{{- define "confidential-inference.modelDownloadPorts" -}}
{{- $root := . -}}
{{- $ports := list -}}
{{- range .Values.inference.model.download.hosts -}}
{{- $port := include "confidential-inference.modelDownloadHostPort" (dict "root" $root "host" .) | int -}}
{{- if not (has $port $ports) -}}
{{- $ports = append $ports $port -}}
{{- end -}}
{{- end -}}
{{- toJson $ports -}}
{{- end }}

{{/* The first fetch-model endpoint. */}}
{{- define "confidential-inference.modelDownloadEndpoint" -}}
{{- include "confidential-inference.modelDownloadEndpoints" . | fromJsonArray | first -}}
{{- end }}

{{/* The pinned addresses of the model source. Each is one allowlist exit. */}}
{{- define "confidential-inference.modelDownloadHostAliases" -}}
{{- include "confidential-inference.sourceHostAliases" .Values.inference.model.download.hosts -}}
{{- end }}

{{/* The hostAliases of a list of model sources, in order, each distinct
address and name once (a name may have more than one address). */}}
{{- define "confidential-inference.sourceHostAliases" -}}
{{- $aliases := list -}}
{{- range . -}}
{{- $alias := dict "ip" .address "hostnames" (list .serverName) -}}
{{- if not (has $alias $aliases) -}}
{{- $aliases = append $aliases $alias -}}
{{- end -}}
{{- end -}}
hostAliases:
  {{- range $aliases }}
  - ip: {{ .ip | quote }}
    hostnames: [{{ first .hostnames | quote }}]
  {{- end }}
{{- end }}

{{/* The mounts of the container that downloads and verifies the model. */}}
{{- define "confidential-inference.modelDownloadMounts" -}}
- name: model-download
  mountPath: {{ include "confidential-inference.modelDownloadDirectory" .root }}
- name: model-download
  mountPath: {{ .path }}
  readOnly: true
- name: model-manifest
  mountPath: {{ include "confidential-inference.modelManifestDirectory" .root }}
  readOnly: true
{{- end }}

{{- define "confidential-inference.modelDownloadVolumes" -}}
- name: model-download
  emptyDir:
    sizeLimit: {{ .Values.inference.model.download.sizeLimit }}
- name: model-manifest
  configMap:
    name: model-manifest
{{- end }}

{{/* The image of the worker containers: the one SGLang engine image. It
holds no model; the worker gets the model from a model server
(inference.model.download) or a C8s model volume. */}}
{{/* The NoExecute tolerations of a node the control plane loses
(scheduling.nodeLossTolerationSeconds), in a pod spec. Kubernetes adds the
same two with 300 s when a pod has none. */}}
{{- define "confidential-inference.nodeLossTolerations" -}}
tolerations:
  {{- range $key := list "node.kubernetes.io/unreachable" "node.kubernetes.io/not-ready" }}
  - key: {{ $key }}
    operator: Exists
    effect: NoExecute
    tolerationSeconds: {{ int $.Values.scheduling.nodeLossTolerationSeconds }}
  {{- end }}
{{- end }}

{{- define "confidential-inference.workerImage" -}}
{{- if hasKey .Values.inference "workerImage" -}}
{{- fail "inference.workerImage was removed: every worker runs the one engine image, images[inference.engineImage]; choose the model with inference.model" -}}
{{- end -}}
{{- $key := .Values.inference.engineImage | default "confidentialSglangEngine" -}}
{{- required (printf "images.%s is required (inference.engineImage)" $key) (index .Values.images $key) -}}
{{- end }}

{{/* The router image: images[router.image], by default the
confidential-sglang router image images.confidentialSglangRouter. */}}
{{- define "confidential-inference.routerImage" -}}
{{- $key := .Values.router.image | default "confidentialSglangRouter" -}}
{{- required (printf "images.%s is required (router.image)" $key) (index .Values.images $key) -}}
{{- end }}

{{/* The --max-running-requests of one worker (of a pair's decode worker with
inference.layout pair): the simulator value, the chart value, or the flag in
workerExtraArgs. 0 when the worker uses its own default. */}}
{{- define "confidential-inference.workerMaxRunningRequests" -}}
{{- if eq (.Values.inference.layout | default "worker") "pair" -}}
{{- int (dig "decode" "maxRunningRequests" 0 .Values.inference.pair) -}}
{{- else if eq .Values.inference.mode "simulator" -}}
{{- int .Values.inference.simulator.maxRunningRequests -}}
{{- else if .Values.inference.maxRunningRequests -}}
{{- int .Values.inference.maxRunningRequests -}}
{{- else -}}
{{- $found := 0 -}}
{{- range .Values.inference.workerExtraArgs -}}
{{- if hasPrefix "--max-running-requests=" . -}}
{{- $found = int (trimPrefix "--max-running-requests=" .) -}}
{{- end -}}
{{- end -}}
{{- $found -}}
{{- end -}}
{{- end }}

{{- /* How long sglang-pair lets its workers finish their requests after
       SIGTERM before it kills them: at least the longest request the gateway
       lets run (SGLang drains in-flight requests on SIGTERM). */}}
{{- define "confidential-inference.pairShutdownSeconds" -}}
{{- max (int .Values.inference.pair.shutdownTimeoutSeconds) (int .Values.gateway.protection.upstreamTimeoutSeconds) -}}
{{- end }}

{{- /* The router's wait for running requests after SIGTERM: at least the
       longest request the gateway lets run. */}}
{{- define "confidential-inference.routerShutdownGraceSeconds" -}}
{{- max (int .Values.router.shutdownGraceSeconds) (int .Values.gateway.protection.upstreamTimeoutSeconds) -}}
{{- end }}

{{- /* The gateway's wait for running requests after its endpoint drain: at
       least the longest request it lets run. */}}
{{- define "confidential-inference.gatewayShutdownGraceSeconds" -}}
{{- max (int .Values.gateway.shutdownGraceSeconds) (int .Values.gateway.protection.upstreamTimeoutSeconds) -}}
{{- end }}
