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

#include "private_join_and_compute/util/file.h"

#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "private_join_and_compute/util/status.inc"

namespace private_join_and_compute {
namespace {

template <typename T1, typename T2>
void AssertOkAndHolds(const T1& expected_value, const StatusOr<T2>& status_or) {
  ASSERT_TRUE(status_or.ok()) << status_or.status();
  EXPECT_EQ(expected_value, status_or.value());
}

class FileTest : public testing::Test {
 public:
  FileTest() : testing::Test(), f_(File::GetFile()) {}

  std::unique_ptr<File> f_;
};

TEST_F(FileTest, WriteDataThenReadTest) {
  EXPECT_TRUE(f_->Open(testing::TempDir() + "/tmp.txt", "wb").ok());
  EXPECT_TRUE(f_->Write("water", 4).ok());
  EXPECT_TRUE(f_->Close().ok());
  EXPECT_TRUE(f_->Open(testing::TempDir() + "/tmp.txt", "rb").ok());
  AssertOkAndHolds(true, f_->HasMore());
  AssertOkAndHolds("wat", f_->Read(3));
  AssertOkAndHolds(true, f_->HasMore());
  AssertOkAndHolds("e", f_->Read(1));
  AssertOkAndHolds(false, f_->HasMore());
  EXPECT_TRUE(f_->Close().ok());
}

TEST_F(FileTest, ReadLineTest) {
  EXPECT_TRUE(f_->Open(testing::TempDir() + "/tmp.txt", "wb").ok());
  EXPECT_TRUE(f_->Write("Line1\nLine2\n\n", 13).ok());
  EXPECT_TRUE(f_->Close().ok());
  EXPECT_TRUE(f_->Open(testing::TempDir() + "/tmp.txt", "r").ok());
  AssertOkAndHolds(true, f_->HasMore());
  AssertOkAndHolds("Line1", f_->ReadLine());
  AssertOkAndHolds(true, f_->HasMore());
  AssertOkAndHolds("Line2", f_->ReadLine());
  AssertOkAndHolds(true, f_->HasMore());
  AssertOkAndHolds("", f_->ReadLine());
  AssertOkAndHolds(false, f_->HasMore());
  EXPECT_TRUE(f_->Close().ok());
}

TEST_F(FileTest, CannotOpenFileIfAnotherFileIsAlreadyOpened) {
  EXPECT_TRUE(f_->Open(testing::TempDir() + "/tmp.txt", "w").ok());
  EXPECT_FALSE(f_->Open(testing::TempDir() + "/tmp1.txt", "w").ok());
  EXPECT_TRUE(f_->Close().ok());
}

TEST_F(FileTest, AllOperationsFailWhenThereIsNoOpenedFile) {
  EXPECT_FALSE(f_->Close().ok());
  EXPECT_FALSE(f_->HasMore().ok());
  EXPECT_FALSE(f_->Read(1).ok());
  EXPECT_FALSE(f_->ReadLine().ok());
  EXPECT_FALSE(f_->Write("w", 1).ok());
}

TEST_F(FileTest, AllOperationsFailWhenThereIsNoOpenedFileAfterClosing) {
  EXPECT_TRUE(f_->Open(testing::TempDir() + "/tmp.txt", "w").ok());
  EXPECT_TRUE(f_->Close().ok());
  EXPECT_FALSE(f_->Close().ok());
  EXPECT_FALSE(f_->HasMore().ok());
  EXPECT_FALSE(f_->Read(1).ok());
  EXPECT_FALSE(f_->ReadLine().ok());
  EXPECT_FALSE(f_->Write("w", 1).ok());
}

TEST_F(FileTest, TestRename) {
  EXPECT_TRUE(f_->Open(testing::TempDir() + "/tmp.txt", "w").ok());
  EXPECT_TRUE(f_->Write("water", 5).ok());
  EXPECT_TRUE(f_->Close().ok());
  EXPECT_TRUE(RenameFile(testing::TempDir() + "/tmp.txt",
                         testing::TempDir() + "/tmp1.txt")
                  .ok());
  EXPECT_FALSE(f_->Open(testing::TempDir() + "/tmp.txt", "r").ok());
  EXPECT_TRUE(f_->Open(testing::TempDir() + "/tmp1.txt", "r").ok());
  AssertOkAndHolds(true, f_->HasMore());
  AssertOkAndHolds("water", f_->Read(5));
  AssertOkAndHolds(false, f_->HasMore());
  EXPECT_TRUE(f_->Close().ok());
}

TEST_F(FileTest, TestDelete) {
  // Create file and delete it.
  EXPECT_TRUE(f_->Open(testing::TempDir() + "/tmp.txt", "w").ok());
  EXPECT_TRUE(f_->Write("water", 5).ok());
  EXPECT_TRUE(f_->Close().ok());
  EXPECT_TRUE(DeleteFile(testing::TempDir() + "/tmp.txt").ok());
  EXPECT_FALSE(f_->Open(testing::TempDir() + "/tmp.txt", "r").ok());

  // Try to delete nonexistent file.
  EXPECT_FALSE(DeleteFile(testing::TempDir() + "/tmp2.txt").ok());
}

TEST_F(FileTest, JoinPathWithMultipleArgs) {
  std::string ret = JoinPath("/tmp", "foo", "bar/", "/baz");
  EXPECT_EQ("/tmp/foo/bar/baz", ret);
}

TEST_F(FileTest, JoinPathWithMultipleArgsStartingWithEndSlashDir) {
  std::string ret = JoinPath("/tmp/", "foo", "bar/", "/baz/");
  EXPECT_EQ("/tmp/foo/bar/baz/", ret);
}

TEST_F(FileTest, ReadLineWithCarriageReturnsTest) {
  EXPECT_TRUE(f_->Open(testing::TempDir() + "/tmp.txt", "wb").ok());
  std::string file_string = "Line1\nLine2\r\nLine3\r\nLine4\n\n";
  EXPECT_TRUE(f_->Write(file_string, file_string.size()).ok());
  EXPECT_TRUE(f_->Close().ok());
  EXPECT_TRUE(f_->Open(testing::TempDir() + "/tmp.txt", "r").ok());
  AssertOkAndHolds(true, f_->HasMore());
  AssertOkAndHolds("Line1", f_->ReadLine());
  AssertOkAndHolds(true, f_->HasMore());
  AssertOkAndHolds("Line2", f_->ReadLine());
  AssertOkAndHolds(true, f_->HasMore());
  AssertOkAndHolds("Line3", f_->ReadLine());
  AssertOkAndHolds(true, f_->HasMore());
  AssertOkAndHolds("Line4", f_->ReadLine());
  AssertOkAndHolds(true, f_->HasMore());
  AssertOkAndHolds("", f_->ReadLine());
  AssertOkAndHolds(false, f_->HasMore());
  EXPECT_TRUE(f_->Close().ok());
}

TEST_F(FileTest, FileDoesNotExist) {
  const Status status = FileExists(testing::TempDir() + "/nonexistent.txt");
  EXPECT_TRUE(absl::IsNotFound(status)) << status;
}

TEST_F(FileTest, FileExists) {
  EXPECT_TRUE(f_->Open(testing::TempDir() + "/newly_written.txt", "wb").ok());
  EXPECT_TRUE(f_->Write("water", 5).ok());
  EXPECT_TRUE(f_->Close().ok());
  // File exists after writing.
  EXPECT_TRUE(FileExists(testing::TempDir() + "/newly_written.txt").ok());
}

TEST_F(FileTest, WriteToUncreatedDirectoryFails) {
  // Write to uncreated directory.
  EXPECT_FALSE(
      f_->Open(testing::TempDir() + "/tmp/nonexsistent/tmp.txt", "wb").ok());
}

TEST_F(FileTest, RecursivelyCreateDir) {
  // Create a directory.
  EXPECT_TRUE(RecursivelyCreateDir(testing::TempDir() + "/tmp/dir1/dir2").ok());
  // Write to the directory.
  EXPECT_TRUE(
      f_->Open(testing::TempDir() + "/tmp/dir1/dir2/tmp.txt", "wb").ok());
  EXPECT_TRUE(f_->Write("water", 5).ok());
  EXPECT_TRUE(f_->Close().ok());
  // File exists after writing.
  EXPECT_TRUE(FileExists(testing::TempDir() + "/tmp/dir1/dir2/tmp.txt").ok());
}

TEST_F(FileTest, RecursivelyDeleteDir) {
  std::string dir = testing::TempDir() + "/tmp/to_delete/dir1/dir2";
  EXPECT_TRUE(RecursivelyCreateDir(dir).ok());
  std::string file = dir + "/tmp.txt";
  EXPECT_TRUE(f_->Open(file, "wb").ok());
  EXPECT_TRUE(f_->Write("water", 5).ok());
  EXPECT_TRUE(f_->Close().ok());
  EXPECT_TRUE(FileExists(file).ok());

  EXPECT_TRUE(RecursivelyDeleteDir(testing::TempDir() + "/tmp/to_delete").ok());
  EXPECT_FALSE(FileExists(file).ok());
  EXPECT_FALSE(FileExists(testing::TempDir() + "/tmp/to_delete").ok());
}

TEST_F(FileTest, SetThenGetFileContentsRoundTripsBinaryData) {
  const std::string path = testing::TempDir() + "/contents.bin";
  const std::string content("line1\r\n\0line2", 13);
  EXPECT_TRUE(SetFileContents(path, content).ok());
  AssertOkAndHolds(content, GetFileContents(path));

  // Overwrites existing content, including with an empty string.
  EXPECT_TRUE(SetFileContents(path, "").ok());
  AssertOkAndHolds("", GetFileContents(path));
}

TEST_F(FileTest, GetFileContentsOfMissingFileIsNotFound) {
  EXPECT_TRUE(absl::IsNotFound(
      GetFileContents(testing::TempDir() + "/missing.bin").status()));
}

TEST_F(FileTest, GetFileContentsOfDirectoryFails) {
  const std::string dir = testing::TempDir() + "/contents_dir";
  EXPECT_TRUE(RecursivelyCreateDir(dir).ok());
  StatusOr<std::string> content = GetFileContents(dir);
  EXPECT_FALSE(content.ok());
  EXPECT_FALSE(absl::IsNotFound(content.status()));
}

TEST_F(FileTest, MatchFiles) {
  const std::string dir = testing::TempDir() + "/match";
  EXPECT_TRUE(RecursivelyCreateDir(dir).ok());
  for (const char* name : {"a.DONE", "b.DONE", "c.FAILED"}) {
    EXPECT_TRUE(SetFileContents(JoinPath(dir, name), "").ok());
  }
  StatusOr<std::vector<std::string>> matches = MatchFiles(dir + "/*.DONE");
  ASSERT_TRUE(matches.ok()) << matches.status();
  std::sort(matches->begin(), matches->end());
  EXPECT_EQ(*matches, (std::vector<std::string>{JoinPath(dir, "a.DONE"),
                                                JoinPath(dir, "b.DONE")}));

  AssertOkAndHolds(std::vector<std::string>(), MatchFiles(dir + "/*.OTHER"));
  AssertOkAndHolds(std::vector<std::string>(),
                   MatchFiles(testing::TempDir() + "/missing_dir/*"));
}

TEST_F(FileTest, GetModificationTime) {
  const std::string path = testing::TempDir() + "/mtime.txt";
  const absl::Time before = absl::Now() - absl::Minutes(1);
  EXPECT_TRUE(SetFileContents(path, "water").ok());
  StatusOr<absl::Time> mtime = GetModificationTime(path);
  ASSERT_TRUE(mtime.ok()) << mtime.status();
  EXPECT_GT(*mtime, before);
  EXPECT_LT(*mtime, absl::Now() + absl::Minutes(1));

  EXPECT_TRUE(absl::IsNotFound(
      GetModificationTime(testing::TempDir() + "/missing.txt").status()));
}

TEST_F(FileTest, Basename) {
  EXPECT_EQ(Basename("/a/b/c.csv"), "c.csv");
  EXPECT_EQ(Basename("c.csv"), "c.csv");
  EXPECT_EQ(Basename("/a/b/"), "");
  EXPECT_EQ(Basename("/"), "");
  EXPECT_EQ(Basename(""), "");
}

TEST_F(FileTest, GetFileSize) {
  const std::string path = testing::TempDir() + "/size.txt";
  EXPECT_TRUE(SetFileContents(path, "water").ok());
  StatusOr<int64_t> size = GetFileSize(path);
  ASSERT_TRUE(size.ok()) << size.status();
  EXPECT_EQ(*size, 5);

  EXPECT_TRUE(absl::IsNotFound(
      GetFileSize(testing::TempDir() + "/missing.txt").status()));
  EXPECT_TRUE(
      absl::IsFailedPrecondition(GetFileSize(testing::TempDir()).status()));
}

TEST_F(FileTest, OpenHandlesNonNulTerminatedViews) {
  const std::string real_path = testing::TempDir() + "/non_nul_view.txt";
  const std::string padded_path = real_path + "/ignored";
  const std::string_view path_view =
      std::string_view(padded_path).substr(0, real_path.size());
  const std::string_view write_mode =
      std::string_view("wb_ignored").substr(0, 2);
  const std::string_view read_mode =
      std::string_view("rb_ignored").substr(0, 2);

  ASSERT_TRUE(f_->Open(path_view, write_mode).ok());
  ASSERT_TRUE(f_->Write("ok", 2).ok());
  ASSERT_TRUE(f_->Close().ok());

  ASSERT_TRUE(f_->Open(path_view, read_mode).ok());
  AssertOkAndHolds("ok", f_->Read(2));
  EXPECT_TRUE(f_->Close().ok());
}

TEST_F(FileTest, OpenMissingFileIsNotFound) {
  const Status status =
      f_->Open(testing::TempDir() + "/missing_for_open.txt", "rb");
  EXPECT_TRUE(absl::IsNotFound(status)) << status;
}

TEST_F(FileTest, OpenAndSetFileContentsOnDirectoryAreFailedPrecondition) {
  const std::string dir = testing::TempDir() + "/open_existing_dir";
  ASSERT_TRUE(RecursivelyCreateDir(dir).ok());

  const Status open_status = f_->Open(dir, "wb");
  EXPECT_TRUE(absl::IsFailedPrecondition(open_status)) << open_status;

  const Status set_status = SetFileContents(dir, "x");
  EXPECT_TRUE(absl::IsFailedPrecondition(set_status)) << set_status;
}

TEST_F(FileTest, OpenSetFileContentsAndFileExistsOnSymlinkLoopAreUnknown) {
  struct UnlinkGuard {
    std::string path;
    ~UnlinkGuard() { ::unlink(path.c_str()); }
  };
  const std::string loop = testing::TempDir() + "/self_symlink_loop";
  ::unlink(loop.c_str());
  ASSERT_EQ(::symlink(loop.c_str(), loop.c_str()), 0);
  UnlinkGuard guard{loop};

  const Status open_read = f_->Open(loop, "rb");
  EXPECT_TRUE(absl::IsUnknown(open_read)) << open_read;

  const Status open_write = f_->Open(loop, "wb");
  EXPECT_TRUE(absl::IsUnknown(open_write)) << open_write;

  const Status set_status = SetFileContents(loop, "x");
  EXPECT_TRUE(absl::IsUnknown(set_status)) << set_status;

  const Status exists_status = FileExists(loop);
  EXPECT_TRUE(absl::IsUnknown(exists_status)) << exists_status;
}

TEST_F(FileTest, OpenAndSetFileContentsInReadOnlyDirArePermissionDenied) {
  struct ChmodRestore {
    std::string path;
    mode_t mode;
    ~ChmodRestore() { ::chmod(path.c_str(), mode); }
  };
  const std::string dir = testing::TempDir() + "/read_only_open_dir";
  ASSERT_TRUE(RecursivelyCreateDir(dir).ok());
  ASSERT_EQ(::chmod(dir.c_str(), 0555), 0);
  ChmodRestore restore{dir, 0755};
  if (::geteuid() == 0 || ::access(dir.c_str(), W_OK) == 0) {
    GTEST_SKIP() << "Process bypasses read-only directory permissions";
  }

  const std::string path = JoinPath(dir, "blocked.txt");
  const Status open_status = f_->Open(path, "wb");
  EXPECT_TRUE(absl::IsPermissionDenied(open_status)) << open_status;

  const Status set_status = SetFileContents(path, "x");
  EXPECT_TRUE(absl::IsPermissionDenied(set_status)) << set_status;

  const Status mkdir_status = RecursivelyCreateDir(JoinPath(dir, "sub"));
  EXPECT_TRUE(absl::IsPermissionDenied(mkdir_status)) << mkdir_status;

  const std::string src = testing::TempDir() + "/rename_blocked_src.txt";
  ASSERT_TRUE(SetFileContents(src, "x").ok());
  struct UnlinkGuard {
    std::string path;
    ~UnlinkGuard() { ::unlink(path.c_str()); }
  } unlink_src{src};
  const Status rename_status = RenameFile(src, path);
  EXPECT_TRUE(absl::IsPermissionDenied(rename_status)) << rename_status;
}

TEST_F(FileTest, RenameMissingFileIsNotFound) {
  const Status status =
      RenameFile(testing::TempDir() + "/rename_missing_src.txt",
                 testing::TempDir() + "/rename_missing_dst.txt");
  EXPECT_TRUE(absl::IsNotFound(status)) << status;
}

}  // namespace
}  // namespace private_join_and_compute
