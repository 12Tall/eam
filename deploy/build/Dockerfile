# Build tools for the Windows installer and code signing (run on Linux):
#   wixl (msitools) builds the MSI from eam-agent.wxs, osslsigncode signs the exe and the MSI.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends wixl msitools osslsigncode ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /work
