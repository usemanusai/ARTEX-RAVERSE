# ARTEX Arsenal Kit — sandbox image (multi-stage)
#
# Authorized security testing only. This builds an isolated container for
# validating, testing and running the kit away from your host.
#
# Two targets:
#   slim  (default dev target)  — pure Python stdlib, no offensive CLIs. Fast.
#   full  (--target full)       — slim + the open-source CLI tools the kit's
#                                 custom tools wrap: nmap, sqlmap, whois, dig,
#                                 nuclei, httpx, subfinder, ffuf, katana.
#
# Commercial/licensed tooling referenced by the MCP presets (IDA Pro, Burp,
# Binary Ninja, Metasploit, Frida, ...) is intentionally NOT installed — bring
# those yourself where licensing allows.

# --- Go builder: compile the ProjectDiscovery tools + ffuf -------------------
FROM golang:bookworm AS go-tools
# GOTOOLCHAIN=auto lets `go install` fetch a newer toolchain when a tool's
# go.mod requires one (official images pin it to "local").
ENV GOBIN=/out CGO_ENABLED=0 GOTOOLCHAIN=auto
RUN mkdir -p /out \
    && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
    && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
    && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    && go install github.com/projectdiscovery/katana/cmd/katana@latest \
    && go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
    && go install github.com/hahwul/dalfox/v2@latest \
    && go install github.com/ffuf/ffuf/v2@latest

# --- slim: pure-stdlib dev/test sandbox (default) ----------------------------
FROM python:3.12-slim AS slim
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY . /app
RUN useradd --create-home --uid 10001 artex \
    && mkdir -p /workspace \
    && chown -R artex:artex /app /workspace
USER artex
WORKDIR /workspace
# Validate the kit, then run the full stdlib unittest suite.
CMD ["sh", "-c", "python /app/scripts/artex_kit.py validate && cd /app && python -m unittest discover -s tests -v"]

# --- full: slim + a comprehensive free-tool UAT toolbox ----------------------
FROM slim AS full
USER root
# Distro packages that are reliably present across Debian releases.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nmap sqlmap whois dnsutils curl wget jq git ca-certificates openssl bash \
        sslscan python3-pip perl libnet-ssleay-perl libio-socket-ssl-perl \
    && rm -rf /var/lib/apt/lists/*
# Python-based scanners via pip (stable across releases, wheels available):
#   sslyze  — TLS/SSL configuration scanner
#   wafw00f — WAF fingerprinting
#   dnsrecon — DNS enumeration
RUN pip install --no-cache-dir --break-system-packages sslyze wafw00f dnsrecon
# testssl.sh — de-facto TLS auditor (single bash script)
RUN git clone --depth 1 https://github.com/drwetter/testssl.sh.git /opt/testssl \
    && ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh
# nikto — web-server scanner (Perl; not packaged in current Debian main)
RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto \
    && ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto
# Go-built binaries from the builder stage (nuclei, httpx, subfinder, katana,
# dnsx, dalfox, ffuf)
COPY --from=go-tools /out/ /usr/local/bin/
# Seed nuclei templates at build time so scans run fast at runtime.
RUN su artex -c "nuclei -update-templates -silent" || true
USER artex
