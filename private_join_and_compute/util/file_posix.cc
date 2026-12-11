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

#include <glob.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <filesystem>  // NOLINT
#include <fstream>
#include <ios>
#include <iterator>
#include <memory>
#include <string>
#include <system_error>  // NOLINT
#include <vector>

#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/time/time.h"
#include "private_join_and_compute/util/file.h"
#include "private_join_and_compute/util/status.inc"

namespace private_join_and_compute {
namespace {

class PosixFile : public File {
 public:
  PosixFile() : File(), f_(nullptr), current_fname_() {}

  ~PosixFile() override {
    if (f_) Close().IgnoreError();
  }

  Status Open(absl::string_view file_name, absl::string_view mode) final {
    if (nullptr != f_) {
      return InternalError(
          absl::StrCat("Open failed:", "File with name ", current_fname_,
                       " has already been opened, close it first."));
    }
    const std::string path(file_name);
    const std::string mode_str(mode);
    errno = 0;
    f_ = fopen(path.c_str(), mode_str.c_str());
    if (nullptr == f_) {
      const int err = errno;
      if (err == 0) {
        return InternalError(
            absl::StrCat("Open failed: Error opening file ", path));
      }
      return absl::ErrnoToStatus(
          err, absl::StrCat("Open failed: Error opening file ", path));
    }
    current_fname_ = path;
    return OkStatus();
  }

  Status Close() final {
    if (nullptr == f_) {
      return InternalError(
          absl::StrCat("Close failed:", "There is no opened file."));
    }
    // fclose() releases the stream even when it fails, so clear f_ first to
    // keep the destructor from closing it again.
    FILE* f = f_;
    f_ = nullptr;
    if (fclose(f)) {
      return InternalError(
          absl::StrCat("Close failed:", "Error closing file ", current_fname_));
    }
    return OkStatus();
  }

  StatusOr<bool> HasMore() final {
    if (nullptr == f_) {
      return InternalError(
          absl::StrCat("HasMore failed:", "There is no opened file."));
    }
    if (feof(f_)) return false;
    if (ferror(f_)) {
      return InternalError(absl::StrCat(
          "HasMore failed:", "Error indicator has been set for file ",
          current_fname_));
    }
    int c = getc(f_);
    if (ferror(f_)) {
      return InternalError(absl::StrCat(
          "HasMore failed:", "Error reading a single character from the file ",
          current_fname_));
    }
    if (ungetc(c, f_) != c) {
      return InternalError(absl::StrCat(
          "HasMore failed:", "Error putting back the peeked character ",
          "into the file ", current_fname_));
    }
    return c != EOF;
  }

  StatusOr<std::string> Read(size_t length) final {
    if (nullptr == f_) {
      return InternalError(
          absl::StrCat("Read failed:", "There is no opened file."));
    }
    std::vector<char> data(length);
    if (fread(data.data(), 1, length, f_) != length) {
      return InternalError(absl::StrCat(
          "condition failed:", "Error reading the file ", current_fname_));
    }
    return std::string(data.begin(), data.end());
  }

  StatusOr<std::string> ReadLine() final {
    if (nullptr == f_) {
      return InternalError(
          absl::StrCat("ReadLine failed:", "There is no opened file."));
    }
    if (fgets(buffer_, LINE_MAX, f_) == nullptr || ferror(f_)) {
      return InternalError(
          absl::StrCat("ReadLine failed:", "Error reading line from the file ",
                       current_fname_));
    }
    std::string content;
    int len = strlen(buffer_);
    // Remove trailing '\n' if present.
    if (len > 0 && buffer_[len - 1] == '\n') {
      // Remove trailing '\r' if present (e.g. on Windows)
      if (len > 1 && buffer_[len - 2] == '\r') {
        content.append(buffer_, len - 2);
      } else {
        content.append(buffer_, len - 1);
      }
    } else {
      // No trailing newline characters
      content.append(buffer_, len);
    }
    return content;
  }

  Status Write(absl::string_view content, size_t length) final {
    if (nullptr == f_) {
      return InternalError(
          absl::StrCat("ReadLine failed:", "There is no opened file."));
    }
    if (fwrite(content.data(), 1, length, f_) != length) {
      return InternalError(absl::StrCat(
          "ReadLine failed:", "Error writing the given data into the file ",
          current_fname_));
    }
    return OkStatus();
  }

 private:
  FILE* f_;
  std::string current_fname_;
  char buffer_[LINE_MAX];
};

// glob() error callback: a missing directory just means no matches, but any
// other error (e.g. EACCES, EIO) aborts the glob so MatchFiles reports it.
int AbortGlobUnlessMissing(const char* /*path*/, int error) {
  return error != ENOENT && error != ENOTDIR;
}

}  // namespace

File* File::GetFile() { return new PosixFile(); }

Status RenameFile(absl::string_view from, absl::string_view to) {
  const std::string from_path(from);
  const std::string to_path(to);
  errno = 0;
  if (0 != rename(from_path.c_str(), to_path.c_str())) {
    const int err = errno;
    const std::string msg =
        absl::StrCat("RenameFile failed: Cannot rename file, ", from_path,
                     " to file, ", to_path);
    return err != 0 ? absl::ErrnoToStatus(err, msg) : InternalError(msg);
  }
  return OkStatus();
}

Status DeleteFile(absl::string_view file_name) {
  const std::string path(file_name);
  errno = 0;
  if (0 != remove(path.c_str())) {
    const int err = errno;
    if (err == ENOENT) {
      return absl::NotFoundError(absl::StrCat("File does not exist: ", path));
    }
    const std::string msg =
        absl::StrCat("DeleteFile failed: Cannot delete file, ", path);
    return err != 0 ? absl::ErrnoToStatus(err, msg) : InternalError(msg);
  }
  return OkStatus();
}

// Checks if a file exists.
// Returns Status::OK for success.
// Error code in case of an error depends on the underlying implementation.
Status FileExists(absl::string_view file_name) {
  const std::string file_path(file_name);
  std::error_code error;
  if (std::filesystem::exists(file_path, error)) {
    return OkStatus();
  }
  if (error) {
    return absl::ErrnoToStatus(
        error.value(), absl::StrCat("FileExists failed for ", file_path));
  }
  return absl::NotFoundError(absl::StrCat("File does not exist: ", file_path));
}

// Recursively creates a directory.
// Returns Status::OK for success.
// Error code in case of an error depends on the underlying implementation.
Status RecursivelyCreateDir(absl::string_view dir_name) {
  std::string dir_path = std::string(dir_name);
  std::error_code error;
  bool created = std::filesystem::create_directories(dir_path, error);
  if (error) {
    const std::string msg =
        absl::StrCat("RecursivelyCreateDir failed: Error (", error.value(),
                     ": ", error.message(), ") for directory: ", dir_path);
    return error.value() != 0 ? absl::ErrnoToStatus(error.value(), msg)
                              : absl::InternalError(msg);
  }
  if (!created) {
    bool is_dir = std::filesystem::is_directory(dir_path, error);
    if (error) {
      const std::string msg =
          absl::StrCat("RecursivelyCreateDir failed: Error (", error.value(),
                       ": ", error.message(), ") for directory: ", dir_path);
      return error.value() != 0 ? absl::ErrnoToStatus(error.value(), msg)
                                : absl::InternalError(msg);
    }
    if (!is_dir) {
      return absl::AlreadyExistsError(absl::StrCat(
          "Directories already exist or creation failed for another reason: ",
          dir_path));
    }
  }
  return OkStatus();
}

Status RecursivelyDeleteDir(absl::string_view dir_name) {
  std::string dir_path = std::string(dir_name);
  std::error_code error;
  std::filesystem::remove_all(dir_path, error);
  if (error) {
    const std::string msg =
        absl::StrCat("RecursivelyDeleteDir failed: Error (", error.value(),
                     ": ", error.message(), ") for directory: ", dir_path);
    return error.value() != 0 ? absl::ErrnoToStatus(error.value(), msg)
                              : absl::InternalError(msg);
  }
  return OkStatus();
}

StatusOr<std::string> GetFileContents(absl::string_view file_name) {
  const std::string path(file_name);
  std::error_code error;
  if (std::filesystem::is_directory(path, error)) {
    return InternalError(
        absl::StrCat("GetFileContents failed: ", path, " is a directory"));
  }
  // Reads until EOF instead of trusting a size taken before opening, which a
  // concurrent RenameFile() over `path` could make stale.
  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    if (!std::filesystem::exists(path, error) && !error) {
      return absl::NotFoundError(absl::StrCat("File does not exist: ", path));
    }
    return InternalError(
        absl::StrCat("GetFileContents failed: Cannot open ", path));
  }
  std::string content{std::istreambuf_iterator<char>(in),
                      std::istreambuf_iterator<char>()};
  if (in.bad()) {
    return InternalError(
        absl::StrCat("GetFileContents failed: Cannot read ", path));
  }
  return content;
}

Status SetFileContents(absl::string_view file_name, absl::string_view content) {
  std::unique_ptr<File> file(File::GetFile());
  Status status = file->Open(file_name, "wb");
  if (!status.ok()) return status;
  status = file->Write(content, content.size());
  Status closed = file->Close();
  return status.ok() ? closed : status;
}

StatusOr<std::vector<std::string>> MatchFiles(absl::string_view pattern) {
  glob_t glob_result = {};
  const int result = glob(std::string(pattern).c_str(), /*flags=*/0,
                          &AbortGlobUnlessMissing, &glob_result);
  std::vector<std::string> matches;
  if (result == 0 && glob_result.gl_pathv != nullptr) {
    matches.assign(glob_result.gl_pathv,
                   glob_result.gl_pathv + glob_result.gl_pathc);
  }
  globfree(&glob_result);
  if (result != 0 && result != GLOB_NOMATCH) {
    return InternalError(absl::StrCat("MatchFiles failed: glob error ", result,
                                      " for ", pattern));
  }
  return matches;
}

StatusOr<absl::Time> GetModificationTime(absl::string_view file_name) {
  const std::string path(file_name);
  struct stat st;
  if (stat(path.c_str(), &st) != 0) {
    if (errno == ENOENT) {
      return absl::NotFoundError(absl::StrCat("File does not exist: ", path));
    }
    return InternalError(absl::StrCat(
        "GetModificationTime failed: Cannot stat ", path, ": ",
        std::error_code(errno, std::generic_category()).message()));
  }
#ifdef __APPLE__
  const struct timespec& mtime = st.st_mtimespec;
#else
  const struct timespec& mtime = st.st_mtim;
#endif
  return absl::TimeFromTimespec(mtime);
}

std::string Basename(absl::string_view path) {
  return std::filesystem::path(std::string(path)).filename().string();
}

StatusOr<int64_t> GetFileSize(absl::string_view file_name) {
  const std::string path(file_name);
  struct stat st;
  if (stat(path.c_str(), &st) != 0) {
    if (errno == ENOENT) {
      return absl::NotFoundError(absl::StrCat("File does not exist: ", path));
    }
    return InternalError(absl::StrCat(
        "GetFileSize failed: Cannot stat ", path, ": ",
        std::error_code(errno, std::generic_category()).message()));
  }
  if (!S_ISREG(st.st_mode)) {
    return absl::FailedPreconditionError(
        absl::StrCat("Not a regular file: ", path));
  }
  return static_cast<int64_t>(st.st_size);
}

}  // namespace private_join_and_compute
