//
// Copyright (C) 2026 The Android Open Source Project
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

#ifndef UPDATE_ENGINE_PAYLOAD_GENERATOR_PRIORITY_THREAD_POOL_H_
#define UPDATE_ENGINE_PAYLOAD_GENERATOR_PRIORITY_THREAD_POOL_H_

#include <atomic>
#include <condition_variable>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <queue>
#include <thread>
#include <vector>

#include <base/logging.h>

namespace chromeos_update_engine {

class PriorityThreadPool {
 public:
  // Internal state to track task completion.
  struct TaskState {
    std::atomic<bool> completed{false};
  };
  using TaskId = std::shared_ptr<TaskState>;

  static PriorityThreadPool& GetInstance() {
    static PriorityThreadPool instance;
    return instance;
  }

  // Initialize with a given number of threads.
  void Init(size_t num_threads) {
    std::unique_lock<std::mutex> lock(mutex_);
    if (!workers_.empty() || num_threads == 0) {
      return;
    }
    num_threads_ = num_threads;
    for (size_t i = 0; i < num_threads; ++i) {
      workers_.emplace_back(&PriorityThreadPool::WorkerLoop, this);
    }
  }

  size_t num_threads() const { return num_threads_; }

  ~PriorityThreadPool() {
    {
      std::unique_lock<std::mutex> lock(mutex_);
      shutting_down_ = true;
    }
    cv_.notify_all();
    for (auto& worker : workers_) {
      if (worker.joinable()) {
        worker.join();
      }
    }
  }

  // Support for non-copyable callables (like lambdas capturing unique_ptr)
  template <typename F>
  TaskId AddWork(F&& work, int priority = 0) {
    auto state = std::make_shared<TaskState>();
    // If we have no worker threads, run the task synchronously on calling
    // thread
    if (workers_.empty()) {
      work();
      state->completed = true;
      return state;
    }
    // We use a shared_ptr for the packaged_task to make the wrapper lambda
    // copyable, as std::function requires copy-constructible callables.
    auto task_ptr =
        std::make_shared<std::packaged_task<void()>>(std::forward<F>(work));

    std::unique_lock<std::mutex> lock(mutex_);
    ready_queue_.emplace(
        Task{[task_ptr]() { (*task_ptr)(); }, priority, state});
    cv_.notify_one();
    return state;
  }

  // Actively wait for a set of tasks to complete.
  // This thread will participate in executing tasks from the queue to avoid
  // deadlocks in nested work environments.
  void WaitAll(const std::vector<TaskId>& handles) {
    size_t i = 0;
    while (i < handles.size()) {
      Task task_to_run;
      {
        std::unique_lock<std::mutex> lock(mutex_);

        // Fast-forward past already completed tasks.
        while (i < handles.size() && (handles[i]->completed)) {
          i++;
        }

        if (i == handles.size() || shutting_down_) {
          return;
        }

        // Wait until our target task is done, or we have something to help
        // with.
        const auto& target = handles[i];
        cv_.wait(lock, [this, &target] {
          return shutting_down_ || target->completed || !ready_queue_.empty();
        });

        if (shutting_down_ || target->completed) {
          continue;
        }

        // Help out by executing the next available task.
        task_to_run = std::move(const_cast<Task&>(ready_queue_.top()));
        ready_queue_.pop();
      }

      ExecuteTask(std::move(task_to_run));
    }
  }

 private:
  struct Task {
    std::function<void()> work;
    int priority{};
    TaskId state;

    // Higher priority integer runs first.
    bool operator<(const Task& other) const {
      return priority < other.priority;
    }
  };

  PriorityThreadPool() = default;

  void ExecuteTask(Task task) {
    if (task.work) {
      task.work();
      std::lock_guard<std::mutex> lock(mutex_);
      task.state->completed = true;
      cv_.notify_all();
    }
  }

  void WorkerLoop() {
    while (true) {
      Task task;
      {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock,
                 [this] { return shutting_down_ || !ready_queue_.empty(); });
        if (shutting_down_ && ready_queue_.empty()) {
          return;
        }
        task = std::move(const_cast<Task&>(ready_queue_.top()));
        ready_queue_.pop();
      }
      ExecuteTask(std::move(task));
    }
  }

  std::vector<std::thread> workers_;
  std::priority_queue<Task> ready_queue_;

  std::mutex mutex_;
  std::condition_variable cv_;
  size_t num_threads_ = 0;
  bool shutting_down_ = false;
};

}  // namespace chromeos_update_engine

#endif  // UPDATE_ENGINE_PAYLOAD_GENERATOR_PRIORITY_THREAD_POOL_H_
