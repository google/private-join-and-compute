/*
 * Copyright 2019 Google LLC.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef PRIVATE_JOIN_AND_COMPUTE_INTERNAL_UTIL_FILE_H_
#define PRIVATE_JOIN_AND_COMPUTE_INTERNAL_UTIL_FILE_H_

#include <cstdint>
#include <initializer_list>
#include <string>
#include <vector>

#include "absl/strings/string_view.h"
#include "absl/time/time.h"
#include "private_join_and_compute/util/status.inc"

namespace private_join_and_compute {

// Renames a file. Overwrites the new file if it exists.
// Returns Status::OK for success.
// Error code in case of an error depends on the underlying implementation.
Status RenameFile(absl::string_view from, absl::string_view to);

// Deletes a file.
// Returns Status::OK for success.
// Error code in case of an error depends on the underlying implementation.
Status DeleteFile(absl::string_view file_name);

// Checks if a file exists.
// Returns Status::OK for success.
// Error code in case of an error depends on the underlying implementation.
Status FileExists(absl::string_view file_name);

// Recursively creates a directory.
// Returns Status::OK for success.
// Error code in case of an error depends on the underlying implementation.
// Usually returns ok if the directory already exists, but this is
// implementation dependent.
Status RecursivelyCreateDir(absl::string_view dir_name);

// Recursively deletes a directory and its contents.
// Returns Status::OK for success.
// Error code in case of an error depends on the underlying implementation.
Status RecursivelyDeleteDir(absl::string_view dir_name);

// Returns the entire contents of a file, which may contain binary data.
// Returns NotFound if the file does not exist.
StatusOr<std::string> GetFileContents(absl::string_view file_name);

// Creates or truncates a file and writes `content` to it. The write is not
// atomic: write to a temporary file and RenameFile() it for that.
Status SetFileContents(absl::string_view file_name, absl::string_view content);

// Returns the paths matching the glob `pattern` (e.g. "/dir/*.txt"), in
// unspecified order. Returns an empty vector, not an error, if nothing matches
// or the directory does not exist.
StatusOr<std::vector<std::string>> MatchFiles(absl::string_view pattern);

// Returns the last modification time of a file or directory.
// Returns NotFound if it does not exist.
StatusOr<absl::Time> GetModificationTime(absl::string_view file_name);

// Returns the part of `path` after the final '/' (or `path` itself if it
// contains no '/', and empty string if `path` ends with '/').
std::string Basename(absl::string_view path);

// Returns the size in bytes of the regular file at `file_name`.
// Returns NotFound if it does not exist and FailedPrecondition if it is a
// directory.
StatusOr<int64_t> GetFileSize(absl::string_view file_name);

class File {
 public:
  virtual ~File() = default;

  // Opens the file_name for file operations applicable based on mode.
  // Returns Status::OK for success.
  // Error code in case of an error depends on the underlying implementation.
  virtual Status Open(absl::string_view file_name, absl::string_view mode) = 0;

  // Closes the opened file. Must be called after opening a file.
  // Returns Status::OK for success.
  // Error code in case of an error depends on the underlying implementation.
  virtual Status Close() = 0;

  // Returns true if there are more data in the file to be read.
  // Returns a status instead in case of an io error in determining if there is
  // more data.
  virtual StatusOr<bool> HasMore() = 0;

  // Returns a data string of size length from reading file if successful.
  // Returns a status in case of an error.
  // This would also return an error status if the read data size is less than
  // the length since it indicates file corruption.
  virtual StatusOr<std::string> Read(size_t length) = 0;

  // Returns a line as string from the file without the trailing '\n' (or "\r\n"
  // in the case of Windows).
  //
  // Returns a status in case of an error.
  virtual StatusOr<std::string> ReadLine() = 0;

  // Writes the given content of size length into the file.
  // Error code in case of an error depends on the underlying implementation.
  virtual Status Write(absl::string_view content, size_t length) = 0;

  // Returns a File object depending on the linked implementation.
  // Caller takes the ownership.
  static File* GetFile();

 protected:
  File() = default;
};

namespace internal {
std::string JoinPathImpl(std::initializer_list<absl::string_view> paths);
}  // namespace internal

// Joins multiple paths together.
//
//  Arguments                  | JoinPath            |
//  ---------------------------+---------------------+
//  '/foo', 'bar'              | /foo/bar            |
//  '/foo/', 'bar'             | /foo/bar            |
//  '/foo', '/bar'             | /foo/bar            |
//  '/foo', '/bar', '/baz'     | /foo/bar/baz        |
//
// All paths will be treated as relative paths, regardless of whether or not
// they start with a leading '/'. That is, all paths will be concatenated
// together, with the appropriate path separator inserted in between.
// Arguments must be convertible to string.
//
// Usage:
// string path = file::JoinPath("/tmp", dirname, filename);
template <typename... T>
std::string JoinPath(const T&... args) {
  return internal::JoinPathImpl({args...});
}

}  // namespace private_join_and_compute

#endif  // PRIVATE_JOIN_AND_COMPUTE_INTERNAL_UTIL_FILE_H_
