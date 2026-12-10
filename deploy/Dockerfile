# syntax=docker/dockerfile:1
# ==============================================================================
# Stage 1: C++23 Builder (Stone Rhino WGE + OWASP CRS v4.3.0 + Gateway Tools)
# ==============================================================================
FROM ubuntu:24.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake ninja-build pkg-config git curl zip unzip tar \
    ca-certificates openjdk-17-jre-headless ragel flex bison autoconf automake \
    libtool libhyperscan-dev libxml2-dev python3 \
    && rm -rf /var/lib/apt/lists/*

# Install ANTLR 4.13.2 jar & vcpkg toolchain
RUN curl -fsSL https://www.antlr.org/download/antlr-4.13.2-complete.jar \
    -o /usr/local/lib/antlr-4.13.2-complete.jar

ENV VCPKG_ROOT=/opt/vcpkg
RUN git clone --depth=1 https://github.com/microsoft/vcpkg.git "${VCPKG_ROOT}" \
    && "${VCPKG_ROOT}/bootstrap-vcpkg.sh" -disableMetrics

WORKDIR /src/wge
COPY . .

RUN cmake -B build/release -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_TOOLCHAIN_FILE="${VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake" \
    -DWGE_BUILD_TOOLS=ON \
    && cmake --build build/release -j"$(nproc)" --target wge_gateway wge_explain_cli dlp_dbsql_bench

# ==============================================================================
# Stage 2: Slim Production Runtime (wge_gateway + ONNX INT8 L2 + SOC Platform)
# ==============================================================================
FROM ubuntu:24.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl libhyperscan5 libxml2 python3 python3-pip python3-numpy \
    && pip3 install --no-cache-dir --break-system-packages onnxruntime==1.20.1 \
    && useradd -m -u 10001 wge \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/wge
COPY --from=builder /src/wge/build/release/tools/wge_gateway /usr/local/bin/wge_gateway
COPY --from=builder /src/wge/build/release/tools/wge_explain_cli /usr/local/bin/wge_explain_cli
COPY --from=builder /src/wge/build/release/tools/dlp_dbsql_bench /usr/local/bin/dlp_dbsql_bench

COPY test/test_data/engin-setup.conf /opt/wge/test/test_data/engin-setup.conf
COPY test/test_data/coreruleset /opt/wge/test/test_data/coreruleset
COPY docs/explainability_integration_kit /opt/wge/docs/explainability_integration_kit
COPY src/common/explainability.h /opt/wge/src/common/explainability.h
COPY tools/l2_sidecar /opt/wge/tools/l2_sidecar
COPY tools/soc_platform /opt/wge/tools/soc_platform
COPY tools/l3_control_plane /opt/wge/tools/l3_control_plane
COPY tools/schema_compiler /opt/wge/tools/schema_compiler
COPY tools/fp_triage /opt/wge/tools/fp_triage
COPY tools/explain_kit/validate_explain_samples.py /opt/wge/tools/explain_kit/validate_explain_samples.py
COPY deploy /opt/wge/deploy

RUN chown -R wge:wge /opt/wge
USER wge
ENV WGE_REPO_ROOT=/opt/wge

EXPOSE 18080 18090 18091
CMD ["/usr/local/bin/wge_gateway", "--host", "0.0.0.0", "--port", "18091", "--repo-root", "/opt/wge", "--extra-rules", "/opt/wge/deploy/rules/dynamic_l3.conf", "--l2-url", "http://127.0.0.1:18080/v1/inspect"]
