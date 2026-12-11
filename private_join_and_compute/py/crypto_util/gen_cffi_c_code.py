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

"""Generates out-of-line CFFI C source code for ssl_util."""

from collections.abc import Sequence
import pathlib

from absl import app
from absl import flags
import cffi

_CDEF_FILE = flags.DEFINE_string(
    'cdef_file',
    default='',
    help='Path to the CFFI cdef header file.',
)
_SOURCE_FILE = flags.DEFINE_string(
    'source_file',
    default='',
    help='Path to the C source preamble file.',
)
_MODULE_NAME = flags.DEFINE_string(
    'module_name',
    default='',
    help='Name of the generated Python C extension module.',
)
_OUTPUT = flags.DEFINE_string(
    'output',
    default='',
    help='Output path for the generated C source file.',
)


def generate_cffi_c_code(
    cdef_path: pathlib.Path,
    source_path: pathlib.Path,
    module_name: str,
    output_path: pathlib.Path,
) -> None:
  """Emits an out-of-line CFFI C source file.

  Args:
    cdef_path: Path to the CFFI cdef declarations file.
    source_path: Path to the C source preamble file.
    module_name: Python module name for the generated extension.
    output_path: Destination path for the emitted C source file.
  """
  ffi = cffi.FFI()
  ffi.cdef(cdef_path.read_text(encoding='utf-8'))
  ffi.set_source(module_name, source_path.read_text(encoding='utf-8'))
  ffi.emit_c_code(str(output_path))


def main(argv: Sequence[str]) -> None:
  if len(argv) > 1:
    raise app.UsageError(f'Too many positional arguments: {argv[1:]}')
  if not all((
      _CDEF_FILE.value,
      _SOURCE_FILE.value,
      _MODULE_NAME.value,
      _OUTPUT.value,
  )):
    raise app.UsageError(
        'All of --cdef_file, --source_file, --module_name, and --output are'
        ' required.'
    )
  generate_cffi_c_code(
      cdef_path=pathlib.Path(_CDEF_FILE.value),
      source_path=pathlib.Path(_SOURCE_FILE.value),
      module_name=_MODULE_NAME.value,
      output_path=pathlib.Path(_OUTPUT.value),
  )


if __name__ == '__main__':
  app.run(main)
