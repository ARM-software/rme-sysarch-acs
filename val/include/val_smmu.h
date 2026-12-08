/** @file
 * Copyright (c) 2022-2026, Arm Limited or its affiliates. All rights reserved.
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

#ifndef __RME_ACS_SMMU_H__
#define __RME_ACS_SMMU_H__

#define SMMU_R_IDR3_XT_MASK (1u << 17)

uint32_t val_smmu_read_r_idr3(uint32_t smmu_index, uint32_t *r_idr3);
uint32_t val_smmu_system_has_xt(uint32_t *has_xt);

#define SMMUv2_IDR0   0x20
#define SMMUv2_IDR1   0x24
#define SMMUv2_IDR2   0x28
#define SMMUv2_IDR3   0x2C
#define SMMUv2_IDR7   0x3C

#define SMMUv3_IDR0   0x00
#define SMMUv3_IDR1   0x04
#define SMMUv3_IDR2   0x08
#define SMMUv3_IDR3   0x0C
#define SMMUv3_IDR5   0x14
#define SMMUv3_IIDR   0x18
#define SMMUv3_AIDR   0x1C
#define SMMUv3_CR0    0x20
#define SMMUv3_CR0_SMMUEN (1U << 0)
#define SMMUv3_GBPA   0x44
#define SMMUv3_GBPA_ABORT (1U << 20)
#define SMMUv3_GBPA_UPDATE (1U << 31)

#define SMMU_DPT_BASE_CFG_DPTPS_SHIFT   0u
#define SMMU_DPT_BASE_CFG_DPTPS_MASK    0x7u
#define SMMU_DPT_BASE_CFG_L0DPTSZ_SHIFT 20u
#define SMMU_DPT_BASE_CFG_L0DPTSZ_MASK  0xFu

typedef struct {
  uint32_t valid;
  uint32_t updated;
  uint64_t smmu_base;
  uint32_t original_cfg;
} VAL_SMMU_DPT_CFG_STATE;

uint32_t
val_smmu_read_cfg(uint32_t offset, uint32_t index);

/* GBPA accesses wait for UPDATE to clear. Quiesce DMA before writing. */
uint32_t
val_smmu_read_gbpa(uint64_t smmu_base, uint32_t *value);

uint32_t
val_smmu_write_gbpa(uint64_t smmu_base, uint32_t value);

uint32_t
val_smmu_read_realm_cfg(uint32_t offset, uint32_t index, uint32_t *value);

uint32_t
val_smmu_read_dpt_base_cfg(uint64_t smmu_base, uint32_t *cfg);

uint32_t
val_smmu_write_root_cr0_sync(uint64_t smmu_base, uint32_t value);

uint32_t
val_smmu_write_dpt_base_cfg(uint64_t smmu_base, uint32_t cfg);

uint32_t
val_smmu_dptps_bits_from_encoding(uint32_t encoding);

uint32_t
val_smmu_select_dptps_encoding(uint64_t address,
                               uint32_t *dptps_encoding,
                               uint32_t *l0dptsz_encoding);

uint32_t
val_smmu_configure_dpt_coverage(uint32_t smmu_index,
                                uint64_t translated_addr,
                                VAL_SMMU_DPT_CFG_STATE *state);

uint32_t
val_smmu_restore_dpt_coverage(const VAL_SMMU_DPT_CFG_STATE *state);

uint32_t
val_smmu_enable(uint32_t smmu_index);

/* Disable Non-secure translations and clear GBPA.ABORT. Quiesce DMA before calling. */
uint32_t
val_smmu_disable(uint32_t smmu_index);

uint32_t
val_smmu_init(void);

void
val_smmu_stop(void);

uint32_t
val_smmu_map(smmu_master_attributes_t master,
             pgt_descriptor_t pgt_desc
             );

uint32_t
val_smmu_unmap(smmu_master_attributes_t master);

uint32_t
smmu_implements_rme_entry(uint32_t num_pe);
uint32_t
smmu_responds_to_gpt_tlb_entry(uint32_t num_pe);

#endif
