# The AuthProxy Tunnel connector, for always-on use (servers, containers, Kubernetes).
#
# Nothing but the static musl binary: no shell, no libc, no package manager. TLS roots are
# compiled into the binary, so the image needs no CA bundle. The binaries are built by CI
# (.github/workflows/docker.yml) and copied in per platform; the image is never built from source
# here, so the release image runs exactly the released binaries.
#
#   docker run --rm -e AUTHPROXY_CONNECTOR_KEY -e AUTHPROXY_CONNECTOR_TO=http://app:3000 \
#     ghcr.io/getauthproxy/connector
FROM scratch

ARG TARGETARCH
COPY --chmod=0555 docker-bin/${TARGETARCH}/authproxy-connector /authproxy-connector
COPY --chmod=0444 LICENSE NOTICE /licenses/

# Unprivileged ("nonroot" in distroless terms). The connector writes nothing it needs: the resume
# hint store is best effort, and a key names its own site.
# ADR-071: `authproxy-connector update` and the update notice know they run in this image (pull a new image instead).
ENV AUTHPROXY_INSTALL_METHOD=container
USER 65532:65532

ENTRYPOINT ["/authproxy-connector"]
CMD ["run"]
