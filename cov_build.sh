#!/bin/bash
#
# Copyright 2020-2025 Comcast Cable Communications Management, LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

# Builds sec_api_2_adapter from scratch in every configuration needed to compile
# all C/C++ sources. Run build_dependencies.sh first. This is the command that
# Coverity should capture.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
DEPS_PREFIX="${DEPS_PREFIX:-${REPO_ROOT}/cmake-build-deps/install}"
BUILD_ROOT="${REPO_ROOT}/cmake-build-cov"
REPORT_DIR="${BUILD_ROOT}/reports"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 2)}"

# Must match the ENABLE_SVP=ON SecApi 3 build so sa_svp.h declarations are visible.
C_FLAGS="${CFLAGS:-} -DENABLE_SVP=1"
CXX_FLAGS="${CXXFLAGS:-} -DENABLE_SVP=1"

# Remove all previous build output so every run recompiles every source.
rm -rf "${BUILD_ROOT}"
mkdir -p "${REPORT_DIR}"

build_config() {
    local name="$1"
    shift
    local dir="${BUILD_ROOT}/${name}"

    echo "=== Configuring ${name} ==="
    cmake -S "${REPO_ROOT}" -B "${dir}" \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
        -DCMAKE_PREFIX_PATH="${DEPS_PREFIX}" \
        -DCMAKE_C_FLAGS="${C_FLAGS}" \
        -DCMAKE_CXX_FLAGS="${CXX_FLAGS}" \
        "$@"

    echo "=== Building ${name} ==="
    cmake --build "${dir}" --parallel "${JOBS}"

    cp "${dir}/compile_commands.json" "${REPORT_DIR}/compile_commands.${name}.json"
}

check_sources() {
    local report="${REPORT_DIR}/source_coverage.txt"
    local git_cmd=(git -c "safe.directory=${REPO_ROOT}" -C "${REPO_ROOT}")
    local total=0 missing=0 f db name configs

    if ! command -v git >/dev/null 2>&1 || ! "${git_cmd[@]}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        echo "WARNING: not a git checkout; skipping tracked source inclusion check" | tee "${report}"
        return 0
    fi

    {
        echo "Tracked C/C++ translation units vs. compilation databases"
        echo "Headers are compiled through these translation units and are not listed."
        echo
        while IFS= read -r f; do
            total=$((total + 1))
            configs=""
            for db in "${REPORT_DIR}"/compile_commands.*.json; do
                name="${db##*/compile_commands.}"
                name="${name%.json}"
                if grep -qF "\"file\": \"${REPO_ROOT}/${f}\"" "${db}"; then
                    configs="${configs:+${configs},}${name}"
                fi
            done
            if [ -n "${configs}" ]; then
                echo "COMPILED  ${f}  [${configs}]"
            else
                echo "MISSING   ${f}"
                missing=$((missing + 1))
            fi
        done < <("${git_cmd[@]}" ls-files -- '*.c' '*.cc' '*.cpp' '*.cxx')
        echo
        echo "Summary: $((total - missing))/${total} tracked translation units compiled, ${missing} missing"
    } > "${report}"

    cat "${report}"
    if [ "${missing}" -ne 0 ]; then
        echo "ERROR: tracked C/C++ sources were not compiled; see ${report}" >&2
        return 1
    fi
}

# Shipping configuration: all optional SoC provisioning disabled.
build_config default

# Enables every #if-guarded provisioning path and the SoC key test path.
build_config all-features \
    -DENABLE_SOC_KEY_TESTS=1 \
    -DENABLE_SOC_PROVISION_WIDEVINE=ON \
    -DENABLE_SOC_PROVISION_PLAYREADY_2K=ON \
    -DENABLE_SOC_PROVISION_PLAYREADY_3K=ON \
    -DENABLE_SOC_PROVISION_NETFLIX=ON \
    -DENABLE_SOC_PROVISION_APPLE_MFI=ON \
    -DENABLE_SOC_PROVISION_APPLE_FAIRPLAY=ON

check_sources

echo "=== Build complete; compilation databases and report in ${REPORT_DIR} ==="
