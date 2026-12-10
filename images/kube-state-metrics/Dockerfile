# golang:1.24.4-bookworm, the Go release upstream used for v2.16.0. It ships
# git, python3 and the CA bundle, so the build installs no packages.
FROM docker.io/library/golang@sha256:10f549dc8489597aa7ed2b62008199bb96717f52a8e8434ea035d5b44368f8a6 AS build

ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 \
    GOTOOLCHAIN=local GOFLAGS=-mod=readonly \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
WORKDIR /src
COPY source.lock /inputs/source.lock
# Every build value comes from source.lock; none comes from the clock or host.
RUN python3 -c 'import json,re,shlex; d=json.load(open("/inputs/source.lock")); s=d["source"]; v={"repository":s["repository"],"commit":s["commit"],"version":s["version"],"commit_date":s["commitDate"],"go_version":d["goVersion"],"go_sum":d["goSumSha256"]}; p={"repository":"https://github.com/kubernetes/kube-state-metrics","commit":"[0-9a-f]{40}","version":"v[0-9]+[.][0-9]+[.][0-9]+","commit_date":"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z","go_version":"go[0-9]+[.][0-9]+[.][0-9]+","go_sum":"[0-9a-f]{64}"}; assert all(re.fullmatch(p[k],v[k]) for k in p), v; print("".join(f"{k}={shlex.quote(x)}\n" for k,x in v.items()), end="")' > /inputs/lock.env \
    && . /inputs/lock.env \
    && test "$(go env GOVERSION)" = "${go_version}" \
    && git init -q . \
    && git remote add origin "${repository}" \
    && git fetch -q --depth=1 origin "${commit}" \
    && git checkout -q --detach FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = "${commit}" \
    && grep -qx "version: \"${version#v}\"" data.yaml \
    && echo "${go_sum}  go.sum" | sha256sum -c --quiet
# Upstream's Makefile injects these variables with a wall-clock date and the
# build host; here the date is the upstream commit date.
RUN . /inputs/lock.env \
    && pkg=github.com/prometheus/common/version \
    && go build -trimpath -buildvcs=false -o /out/kube-state-metrics \
       -ldflags "-s -w -X ${pkg}.Version=${version} -X ${pkg}.Revision=${commit} -X ${pkg}.Branch= -X ${pkg}.BuildUser=confidential-inference -X ${pkg}.BuildDate=${commit_date}" \
       .

FROM scratch
ARG SOURCE_DATE_EPOCH
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/kube-state-metrics /kube-state-metrics
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
LABEL org.opencontainers.image.description="kube-state-metrics built from the pinned upstream source"
LABEL org.opencontainers.image.licenses="Apache-2.0"
LABEL ai.confidential.upstream.source="https://github.com/kubernetes/kube-state-metrics"
LABEL ai.confidential.upstream.revision="291a9628407643cc8ef134e1f877709aad012fdd"
LABEL ai.confidential.upstream.version="v2.16.0"
LABEL ai.confidential.kube-state-metrics.go-sum.sha256="885bcbc589810a047b91953995fe97aa1d6e8751e4c3110d526d1bb9076e03e6"
LABEL ai.confidential.build.image="docker.io/library/golang@sha256:10f549dc8489597aa7ed2b62008199bb96717f52a8e8434ea035d5b44368f8a6"
LABEL ai.confidential.build.source-date-epoch="${SOURCE_DATE_EPOCH}"
# No /etc/passwd in scratch, so the user is numeric: the chart's nobody uid.
USER 65534:65534
EXPOSE 8080 8081
ENTRYPOINT ["/kube-state-metrics", "--port=8080", "--telemetry-port=8081"]
