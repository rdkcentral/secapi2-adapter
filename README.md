# sec_api_2_adapter

## Summary

sec_api_2_adapter is a SOC neutral implementation of SecApi 2.3 that uses SecApi 3 as it's cryptographic implementation.
sec_api_2_adapter uses SecApi 2.3 unit tests to test the library.

There are a few features in SecApi 2.3 that are not supported due to incompatibility with SecApi 3:

- SecCipher_ProcessCtrWithOpaqueDataShift (Data shift not supported)
- SecCipher_ProcessCtrWithDataShift (Data shift not supported)
- SecProcessor_GetInstance (Deprecated function)
- SecOpaqueBuffer_Release (Not supported by SecApi 3)
- SecCodeIntegrity_SecureBootEnabled (Not supported by SecApi 3)
- SecSVP_SetTime (Not supported by SecApi 3)

Calling any of these functions will return a SEC_RESULT_UNIMPLEMENTED_FEATURE error.

## Directories

- The include directory contains the SecApi 2.3 API include files.
- The src directory contains the sources for the sec_api_2_adapter.
- The test directory contains the SecApi 2.3 tests that have been modified to test the sec_api_2_adapter.
- The cmake directory contains additional cmake build helper files.
- The root directory contains the master cmake build files.

## Building

### Generate Build Files

To build sec_api_2_adapter, first run cmake to generate build files.

The build assumes that the following packages have already been installed:
YAJL - include -DYAJL_ROOT=<directory> if not found
OPENSSL - include -DOPENSSL_ROOT_DIR=<directory> if not found
SecApi3 - include -DSACLIENT_ROOT=<directory> if not found
Add -DCMAKE_INSTALL_PREFIX=<directory> to install to a non-standard install directory.


```
cmake -S . -B cmake-build
```


### Build

To build sec_api_2_adapter, run a cmake build

```
cmake --build cmake-build
```

This creates a library, libsec_api.(so/dll/dylib) containing the adapter code (the extension .so/.dll/.dylib
created depends on which platform you are building on). It also creates a test application, sec_api_2_adapter_test, to
test the library.

SOC and root key tests are also disabled by default. To enable these tests, add -DENABLE_SOC_KEY_TESTS=1. The test_root
key defined in test_creds_clear.cpp must match the root key defined on the test device for these tests to pass.

Run unit test suite

```
cmake-build/sec_api_2_adapter_test
```

The tests for the reference implementation expect a SA_TEST_CLEAR_SOC_KEY_FORMAT to
exist so that SOC based key containers can be tested.


### Install

To install sec_api_2_adapter, run a cmake install

```
cmake --install cmake-build
```

This copies the include files, the library, libsec_api.(so/dll/dylib) containing the adapter code (the
extension .so/.dll/.dylib created depends on which platform you are building on), and the test application,
sec_api_2_adapter_test, to their appropriate locations on the system.

## Native Full Build (Coverity)

`build_dependencies.sh` and `cov_build.sh` provide a self-contained native Linux build used by the
`.github/workflows/native_full_build.yml` workflow (container `ghcr.io/rdkcentral/docker-rdk-ci:latest`) and by
the RDKM-managed Coverity scans.

### Dependency setup (run before Coverity capture)

```
bash ./build_dependencies.sh
```

- Installs `build-essential`, `cmake`, `git`, `libssl-dev`, and `libyajl-dev` with `apt-get` (via `sudo` when not
  root).
- Clones [tasecureapi](https://github.com/rdkcentral/tasecureapi) (`TASECUREAPI_REF`, default `main`) and builds
  and installs SecApi 3 (`libsaclient`) with `-DENABLE_SVP=ON -DBUILD_TESTS=OFF` into `cmake-build-deps/install`.
  SVP is required because the adapter calls the `sa_svp_*` API unconditionally.
- Optional environment overrides: `DEPS_DIR`, `DEPS_PREFIX`, `TASECUREAPI_REPO`, `TASECUREAPI_REF`, `JOBS`.

### Component build (the command Coverity captures)

```
bash ./cov_build.sh
```

The script deletes `cmake-build-cov/` on every run so all sources are recompiled, appends `-DENABLE_SVP=1` to any
existing `CFLAGS`/`CXXFLAGS`, and builds `libsec_api` and `sec_api_2_adapter_test` in two configurations:

| Build directory                  | Options                                                         | Purpose                                     |
|----------------------------------|-----------------------------------------------------------------|---------------------------------------------|
| `cmake-build-cov/default`        | none                                                            | Shipping configuration                      |
| `cmake-build-cov/all-features`   | `ENABLE_SOC_KEY_TESTS=1`, all `ENABLE_SOC_PROVISION_*=ON`       | `#if`-guarded SoC provisioning and key tests |

Both configurations are needed: `src/sec_adapter_soc_provisioning.c` only compiles provisioning code when the
`ENABLE_SOC_PROVISION_*` options are on, and `test/openssl/src/test_creds_soc.cpp` has a separate branch for each
`ENABLE_SOC_KEY_TESTS` setting.

Outputs in `cmake-build-cov/reports/`:

- `compile_commands.default.json`, `compile_commands.all-features.json`
- `source_coverage.txt`: every Git-tracked `.c`/`.cpp` file and the configurations that compiled it. The build
  fails if a tracked translation unit is not compiled.

Intentionally not built:

- `OPENSSL_VERSION_NUMBER < 0x10100000L` branches (OpenSSL 1.0.2 is not available in the CI container).
- `SEC_TARGET_IOS`/`SEC_TARGET_TVOS` (Apple-only), `SEC_PLATFORM_OPENSSL` (references a header that is not in this
  repository), and `ENABLE_FULL_LOGS` (only changes a test logging macro value).
- tasecureapi sources, which are a prebuilt dependency and are not part of this component.

A successful build and a complete `source_coverage.txt` show that sources compile; they do not by themselves
confirm Coverity analysis results.
