//
// Copyright (C) 2020 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

#include <gtest/gtest.h>

#include "update_engine/payload_consumer/install_plan.h"
#include "update_engine/common/fake_boot_control.h"
#include "update_engine/update_metadata.pb.h"

namespace chromeos_update_engine {

TEST(InstallPlanTest, DuplicatePartitionReplacementTest) {
  FakeBootControl fake_boot_control;
  InstallPlan install_plan;
  PartitionUpdate part;
  part.set_partition_name("system");
  part.mutable_new_partition_info()->set_size(4096);
  part.mutable_new_partition_info()->set_hash("hash1");

  std::vector<PartitionUpdate> partitions = {part};
  ErrorCode error{};

  // First call should add one partition
  ASSERT_TRUE(install_plan.ParsePartitions(
      partitions, &fake_boot_control, 4096, &error));
  ASSERT_EQ(install_plan.partitions.size(), 1UL);
  ASSERT_EQ(install_plan.partitions[0].name, "system");
  ASSERT_EQ(install_plan.partitions[0].target_hash,
            brillo::Blob({'h', 'a', 's', 'h', '1'}));

  // Second call with same partition name but different info should REPLACE it
  part.mutable_new_partition_info()->set_hash("hash2");
  partitions = {part};
  ASSERT_TRUE(install_plan.ParsePartitions(
      partitions, &fake_boot_control, 4096, &error));
  ASSERT_EQ(install_plan.partitions.size(), 1UL);
  ASSERT_EQ(install_plan.partitions[0].name, "system");
  ASSERT_EQ(install_plan.partitions[0].target_hash,
            brillo::Blob({'h', 'a', 's', 'h', '2'}));
}

TEST(InstallPlanTest, Dump) {
  InstallPlan install_plan;
  install_plan.download_url = "foo-download-url";
  install_plan.payload = {
      .payload_urls = {"url1", "url2"},
      .metadata_signature = "foo-signature",
      .hash = {0xb2, 0xb3},
      .fp = "foo-fp",
      .app_id = "foo-app-id",
  };
  install_plan.source_slot = BootControlInterface::kInvalidSlot;
  install_plan.target_slot = BootControlInterface::kInvalidSlot;
  install_plan.partitions = {{
      .name = "foo-partition_name",
      .source_path = "foo-source-path",
      .source_hash = {0xb1, 0xb2},
      .target_path = "foo-target-path",
      .readonly_target_path = "mountable-device",
      .target_hash = {0xb3, 0xb4},
      .postinstall_path = "foo-path",
      .filesystem_type = "foo-type",
  }};

  EXPECT_EQ(install_plan.ToString(),
            R"(type: new_update
source_slot: INVALID
target_slot: INVALID
initial url: foo-download-url
hash_checks_mandatory: false
powerwash_required: false
switch_slot_on_reboot: true
run_post_install: true
write_verity: true
Partition: foo-partition_name
  source_size: 0
  source_path: foo-source-path
  source_hash: B1B2
  target_size: 0
  target_path: foo-target-path
  target_hash: B3B4
  run_postinstall: false
  postinstall_path: foo-path
  readonly_target_path: mountable-device
  filesystem_type: foo-type
Payload Information: 
  urls: (url1,url2)
  size: 0
  metadata_size: 0
  metadata_signature: foo-signature
  hash: B2B3
  type: unknown
  fingerprint: foo-fp
  app_id: foo-app-id
  already_applied: false)");
}

}  // namespace chromeos_update_engine
