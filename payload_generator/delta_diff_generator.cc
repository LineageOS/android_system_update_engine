//
// Copyright (C) 2012 The Android Open Source Project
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

#include "update_engine/payload_generator/delta_diff_generator.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <algorithm>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <base/logging.h>

#include "update_engine/common/utils.h"
#include "update_engine/payload_consumer/file_descriptor.h"
#include "update_engine/payload_generator/ab_generator.h"
#include "update_engine/payload_generator/annotated_operation.h"
#include "update_engine/payload_generator/blob_file_writer.h"
#include "update_engine/payload_generator/cow_size_estimator.h"
#include "update_engine/payload_generator/delta_diff_utils.h"
#include "update_engine/payload_generator/full_update_generator.h"
#include "update_engine/payload_generator/merge_sequence_generator.h"
#include "update_engine/payload_generator/payload_file.h"
#include "update_engine/payload_generator/priority_thread_pool.h"
#include "update_engine/update_metadata.pb.h"

using std::string;
using std::unique_ptr;
using std::vector;

namespace chromeos_update_engine {

// bytes
const size_t kRootFSPartitionSize = static_cast<size_t>(2) * 1024 * 1024 * 1024;

namespace {

bool IsDynamicPartition(const PayloadGenerationConfig& config,
                        const std::string& partition_name) {
  for (const auto& group : config.target.dynamic_partition_metadata->groups()) {
    const auto& names = group.partition_names();
    if (std::find(names.begin(), names.end(), partition_name) != names.end()) {
      return true;
    }
  }
  return false;
}

bool ProcessPartition(const PayloadGenerationConfig& config,
                      const PartitionConfig& old_part,
                      const PartitionConfig& new_part,
                      BlobFileWriter* file_writer,
                      std::vector<AnnotatedOperation>* aops,
                      std::vector<CowMergeOperation>* cow_merge_sequence,
                      android::snapshot::CowSizeInfo* cow_info,
                      OperationsGenerator* strategy) {
  LOG(INFO) << "Started an async task to process partition " << new_part.name;
  bool success = strategy->GenerateOperations(
      config, old_part, new_part, file_writer, aops);
  if (!success) {
    // ABORT the entire process, so that developer can look
    // at recent logs and diagnose what happened
    LOG(FATAL) << "GenerateOperations(" << old_part.name << ", "
               << new_part.name << ") failed";
  }

  bool snapshot_enabled =
      config.target.dynamic_partition_metadata &&
      config.target.dynamic_partition_metadata->snapshot_enabled();
  if (!snapshot_enabled || !IsDynamicPartition(config, new_part.name)) {
    return true;
  }
  // Skip cow size estimation if VABC isn't enabled
  if (!config.target.dynamic_partition_metadata->vabc_enabled()) {
    return true;
  }
  if (!old_part.path.empty()) {
    auto generator = MergeSequenceGenerator::Create(*aops, new_part.name);
    if (!generator || !generator->Generate(cow_merge_sequence)) {
      LOG(FATAL) << "Failed to generate merge sequence";
    }
  }

  LOG(INFO) << "Estimating COW size for partition: " << new_part.name;
  // Need the contents of source/target image bytes when doing
  // dry run.
  auto target_fd = std::make_unique<EintrSafeFileDescriptor>();
  target_fd->Open(new_part.path.c_str(), O_RDONLY);

  google::protobuf::RepeatedPtrField<InstallOperation> operations;

  for (const AnnotatedOperation& aop : *aops) {
    *operations.Add() = aop.op;
  }

  FileDescriptorPtr source_fd = std::make_shared<EintrSafeFileDescriptor>();
  source_fd->Open(old_part.path.c_str(), O_RDONLY);

  *cow_info = EstimateCowSizeInfo(
      std::move(source_fd),
      std::move(target_fd),
      std::move(operations),
      {cow_merge_sequence->begin(), cow_merge_sequence->end()},
      config.block_size,
      config.target.dynamic_partition_metadata->vabc_compression_param(),
      new_part.size,
      old_part.size,
      config.enable_vabc_xor,
      config.target.dynamic_partition_metadata->cow_version(),
      config.target.dynamic_partition_metadata->compression_factor());

  // add a 1% overhead to our estimation
  cow_info->cow_size = cow_info->cow_size * 1.01;
  if (config.target.dynamic_partition_metadata->cow_version() >= 3) {
    cow_info->op_count_max = std::max(int(cow_info->op_count_max), 25);
  }
  // ops buffer size == 0 for v2 version of cow format
  LOG(INFO) << "Estimated COW size for partition: " << new_part.name << " "
            << cow_info->cow_size
            << " ops buffer size: " << cow_info->op_count_max;
  return true;
}

}  // namespace

bool GenerateUpdatePayloadFile(const PayloadGenerationConfig& config,
                               const string& output_path,
                               const string& private_key_path,
                               uint64_t* metadata_size) {
  if (!config.version.Validate()) {
    LOG(ERROR) << "Unsupported major.minor version: " << config.version.major
               << "." << config.version.minor;
    return false;
  }

  // Create empty payload file object.
  PayloadFile payload;
  TEST_AND_RETURN_FALSE(payload.Init(config));

  ScopedTempFile data_file("CrAU_temp_data.XXXXXX", true);
  {
    off64_t data_file_size = 0;
    BlobFileWriter blob_file(data_file.fd(), &data_file_size);
    if (config.is_delta) {
      TEST_EQ(config.source.partitions.size(), config.target.partitions.size());
    }
    static const PartitionConfig empty_part("");
    std::vector<std::vector<AnnotatedOperation>> all_aops;
    all_aops.resize(config.target.partitions.size());

    std::vector<std::vector<CowMergeOperation>> all_merge_sequences;
    all_merge_sequences.resize(config.target.partitions.size());

    std::vector<android::snapshot::CowSizeInfo> all_cow_info(
        config.target.partitions.size());

    PriorityThreadPool& thread_pool = PriorityThreadPool::GetInstance();

    LOG(INFO) << "Using " << thread_pool.num_threads() << " threads to process "
              << config.target.partitions.size() << " partitions";

    std::vector<PriorityThreadPool::TaskId> tasks;
    std::vector<uint8_t> successes(config.target.partitions.size(), 0);
    for (size_t i = 0; i < config.target.partitions.size(); i++) {
      const PartitionConfig& old_part =
          config.is_delta ? config.source.partitions[i] : empty_part;
      const PartitionConfig& new_part = config.target.partitions[i];
      LOG(INFO) << "Partition name: " << new_part.name;
      LOG(INFO) << "Partition size: " << new_part.size;
      LOG(INFO) << "Block count: " << new_part.size / config.block_size;

      // Select payload generation strategy based on the config.
      unique_ptr<OperationsGenerator> strategy;
      if (!old_part.path.empty()) {
        // Delta update.
        LOG(INFO) << "Using generator ABGenerator() for partition "
                  << new_part.name;
        strategy.reset(new ABGenerator());
      } else {
        LOG(INFO) << "Using generator FullUpdateGenerator() for partition "
                  << new_part.name;
        strategy.reset(new FullUpdateGenerator());
      }

      tasks.push_back(thread_pool.AddWork(
          [&, &success = successes[i], strategy(std::move(strategy)), i]() {
            success = ProcessPartition(config,
                                       old_part,
                                       new_part,
                                       &blob_file,
                                       &all_aops[i],
                                       &all_merge_sequences[i],
                                       &all_cow_info[i],
                                       strategy.get());
          },
          config.target.partitions[i].size / config.block_size));
    }
    thread_pool.WaitAll(tasks);

    for (size_t i = 0; i < config.target.partitions.size(); i++) {
      TEST_AND_RETURN_FALSE(successes[i]);
      const PartitionConfig& old_part =
          config.is_delta ? config.source.partitions[i] : empty_part;
      const PartitionConfig& new_part = config.target.partitions[i];
      TEST_AND_RETURN_FALSE(
          payload.AddPartition(old_part,
                               new_part,
                               std::move(all_aops[i]),
                               std::move(all_merge_sequences[i]),
                               all_cow_info[i]));
    }
  }
  data_file.CloseFd();

  LOG(INFO) << "Writing payload file...";
  // Write payload file to disk.
  TEST_AND_RETURN_FALSE(payload.WritePayload(
      output_path, data_file.path(), private_key_path, metadata_size));

  LOG(INFO) << "All done. Successfully created delta file with "
            << "metadata size = " << *metadata_size;
  return true;
}

}  // namespace chromeos_update_engine
