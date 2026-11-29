# The Mode A verifier and the pinned Barretenberg it checks proofs with.
#
# NOT BUILT OR RUN YET: written from the CI install steps
# (.github/workflows/modea-circuit.yml), never executed. Expect to fix it on
# first use. Two things to check then: that the Barretenberg build bbup
# installs runs on this base image (it is published for x86-64 Linux), and
# whether `bb verify` downloads reference data to /home/verifier/.bb-crs on
# its first proof (if so, the first check is slow and needs outbound access).
#
# Build from the repository root:
#   docker build -f deploy/verifier/Dockerfile -t zkpof-verifier .
# Run (the config and database live in a mounted directory):
#   docker run --rm -p 127.0.0.1:8787:8787 -v "$PWD/verifier-data:/data" \
#     -e ZKPOF_MODEA_BACKEND_TOKEN -e ZKPOF_MODEA_STAFF_TOKEN zkpof-verifier

FROM rust:1.93-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p zk-pof-modea-verifier -p zk-pof-modea-publisher

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl bash jq \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 verifier
USER verifier
WORKDIR /home/verifier
COPY --chown=verifier circuits/membership/toolchain.env /home/verifier/toolchain.env
# The same pinned version the verifier refuses to start without.
RUN set -eu; . /home/verifier/toolchain.env; \
    curl -fsSL https://raw.githubusercontent.com/AztecProtocol/aztec-packages/refs/heads/next/barretenberg/bbup/install | bash; \
    "$HOME/.bb/bbup" -v "$bb"; \
    "$HOME/.bb/bb" --version
COPY --from=build /src/target/release/zkpof-modea-verifier /src/target/release/zkpof-publish /usr/local/bin/
ENV ZKPOF_BB=/home/verifier/.bb/bb
VOLUME /data
EXPOSE 8787
CMD ["zkpof-modea-verifier", "/data/verifier-config.json"]
