# Copyright 2019 Google LLC.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

load("@rules_python//python:packaging.bzl", "py_wheel")

package(default_visibility = ["//visibility:public"])

config_setting(
    name = "linux_x86_64",
    constraint_values = [
        "@platforms//os:linux",
        "@platforms//cpu:x86_64",
    ],
)

config_setting(
    name = "linux_aarch64",
    constraint_values = [
        "@platforms//os:linux",
        "@platforms//cpu:aarch64",
    ],
)

config_setting(
    name = "macos_arm64",
    constraint_values = [
        "@platforms//os:macos",
        "@platforms//cpu:aarch64",
    ],
)

config_setting(
    name = "macos_x86_64",
    constraint_values = [
        "@platforms//os:macos",
        "@platforms//cpu:x86_64",
    ],
)

# Creates private_join_and_compute-0.0.1-cp312-cp312-<platform>.whl
py_wheel(
    name = "private_join_and_compute_wheel",
    # This should match the project name on PyPI. It's also the name that is used to refer to the
    # package in other packages' dependencies.
    abi = "cp312",
    classifiers = [
        "License :: OSI Approved :: Apache Software License",
    ],
    description_file = "README",
    distribution = "private_join_and_compute",
    platform = select({
        ":linux_x86_64": "linux_x86_64",
        ":linux_aarch64": "linux_aarch64",
        ":macos_arm64": "macosx_11_0_arm64",
        ":macos_x86_64": "macosx_10_15_x86_64",
    }),
    python_tag = "cp312",
    requires = [
        "absl-py",
        "cffi",
        "six",
    ],
    version = "0.0.1",
    deps = [
        "//private_join_and_compute/py/ciphers:ec_cipher",
        "//private_join_and_compute/py/crypto_util:_ssl_util_cffi.so",
        "//private_join_and_compute/py/crypto_util:converters",
        "//private_join_and_compute/py/crypto_util:elliptic_curve",
        "//private_join_and_compute/py/crypto_util:ssl_util",
        "//private_join_and_compute/py/crypto_util:supported_curves",
        "//private_join_and_compute/py/crypto_util:supported_hashes",
    ],
)
