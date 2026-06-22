//
// Copyright (C) 2015 The Android Open Source Project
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

#ifndef UPDATE_ENGINE_COMMON_PLATFORM_CONSTANTS_H_
#define UPDATE_ENGINE_COMMON_PLATFORM_CONSTANTS_H_

namespace chromeos_update_engine {
namespace constants {

// Path to the location of the public half of the payload key. The payload key
// is used to sign the contents of the payload binary file: the manifest and the
// whole payload.
extern const char kUpdatePayloadPublicKeyPath[];

// Path to the location of the zip archive file that contains PEM encoded X509
// certificates. e.g. 'system/etc/security/otacerts.zip'.
extern const char kUpdateCertificatesPath[];

// Path to the directory containing all the SSL certificates accepted by
// update_engine when sending requests to the download server (if
// HTTPS is used).
extern const char kCACertificatesPath[];

// The stateful directory used by update_engine.
extern const char kNonVolatileDirectory[];

#ifdef __ANDROID_RECOVERY__
constexpr bool kIsRecovery = true;
#else
constexpr bool kIsRecovery = false;
#endif

}  // namespace constants
}  // namespace chromeos_update_engine

#endif  // UPDATE_ENGINE_COMMON_PLATFORM_CONSTANTS_H_
