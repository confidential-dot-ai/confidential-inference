FROM docker.io/library/python@sha256:e6dae589c1c05976188fd3bd019afd091445fc533ed2ea29001beddc7368a9c8

# Alpine security fixes not yet in the base image.
RUN apk add --no-cache --no-logfile \
      busybox=1.37.0-r32 \
      busybox-binsh=1.37.0-r32 \
      krb5-libs=1.22.3-r0 \
      libcrypto3=3.5.10-r0 \
      libssl3=3.5.10-r0 \
      ssl_client=1.37.0-r32 \
      zlib=1.4-r0

ARG SOURCE_REVISION
ARG SOURCE_DATE_EPOCH
LABEL org.opencontainers.image.title="Confidential Inference rollout client"
LABEL org.opencontainers.image.description="Python runtime for the exact client command pinned in a transition policy"
LABEL org.opencontainers.image.source="https://github.com/confidential-dot-ai/confidential-inference"
LABEL org.opencontainers.image.revision="${SOURCE_REVISION}"
LABEL org.opencontainers.image.version="sha-${SOURCE_REVISION}"
LABEL org.opencontainers.image.licenses="Apache-2.0"
LABEL org.opencontainers.image.base.name="docker.io/library/python"
LABEL org.opencontainers.image.base.digest="sha256:e6dae589c1c05976188fd3bd019afd091445fc533ed2ea29001beddc7368a9c8"
LABEL ai.confidential.build.source-date-epoch="${SOURCE_DATE_EPOCH}"
