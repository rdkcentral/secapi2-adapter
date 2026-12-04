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

# Installs native packages and builds SecApi 3 (tasecureapi libsaclient) so that
# cov_build.sh can build sec_api_2_adapter. Run this before Coverity capture.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
DEPS_DIR="${DEPS_DIR:-${REPO_ROOT}/cmake-build-deps}"
DEPS_PREFIX="${DEPS_PREFIX:-${DEPS_DIR}/install}"
TASECUREAPI_REPO="${TASECUREAPI_REPO:-https://github.com/rdkcentral/tasecureapi.git}"
TASECUREAPI_REF="${TASECUREAPI_REF:-main}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 2)}"

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
fi

if command -v apt-get >/dev/null 2>&1; then
    echo "=== Installing native packages ==="
    export DEBIAN_FRONTEND=noninteractive
    $SUDO apt-get update
    $SUDO apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        git \
        libssl-dev \
        libyajl-dev
else
    echo "apt-get not found; assuming gcc/g++, cmake, git, OpenSSL and YAJL dev packages are installed"
fi

echo "=== Building tasecureapi (${TASECUREAPI_REF}) into ${DEPS_PREFIX} ==="
rm -rf "${DEPS_DIR}"
mkdir -p "${DEPS_DIR}"
git clone --depth 1 --branch "${TASECUREAPI_REF}" "${TASECUREAPI_REPO}" "${DEPS_DIR}/tasecureapi"

# The adapter calls the sa_svp_* API unconditionally, so SecApi 3 must be built with SVP.
cmake -S "${DEPS_DIR}/tasecureapi/reference" -B "${DEPS_DIR}/tasecureapi-build" \
    -DENABLE_SVP=ON \
    -DBUILD_TESTS=OFF \
    -DBUILD_DOC=OFF \
    -DCMAKE_INSTALL_PREFIX="${DEPS_PREFIX}"
cmake --build "${DEPS_DIR}/tasecureapi-build" --parallel "${JOBS}"
cmake --install "${DEPS_DIR}/tasecureapi-build"

echo "=== Dependencies ready: ${DEPS_PREFIX} ==="
