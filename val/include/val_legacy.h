/** @file
 * Copyright (c) 2023-2026, Arm Limited or its affiliates. All rights reserved.
 * SPDX-License-Identifier : Apache-2.0

 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 **/

#ifndef __VAL_LEGACY_H__
#define __VAL_LEGACY_H__

#include "val_pe.h"

uint32_t legacy_tz_support_check_entry(uint32_t num_pe);
uint32_t legacy_tz_rme_capability_hidden_entry(uint32_t num_pe);
uint32_t legacy_tz_en_drives_root_to_secure_entry(uint32_t num_pe);
uint32_t legacy_tz_enable_reset_check_entry(uint32_t num_pe);

#endif /* __VAL_LEGACY_H__ */
