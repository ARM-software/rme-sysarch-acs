/** @file
 * Copyright (c) 2024-2026, Arm Limited or its affiliates. All rights reserved.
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

#ifndef __RME_ACS_DA_H__
#define __RME_ACS_DA_H__

#include "pal_interface.h"

uint32_t val_is_coherent_da_supported(void);

void val_da_get_addr_asso_block_base(uint32_t *num_sel_ide_stream_supp,
                         uint32_t *num_tc_supp,
                         uint32_t *current_base_offset,
                         uint32_t bdf,
                         uint32_t *num_addr_asso_block,
                         uint32_t *rid_limit,
                         uint32_t *rid_base,
                         uint32_t reg_value);

void val_da_get_next_rid_values(uint32_t *current_base_offset,
                    uint32_t *num_addr_asso_block,
                    uint32_t bdf,
                    uint32_t *next_rid_limit,
                    uint32_t *next_rid_base);

uint32_t val_device_session_open(uint32_t bdf);
uint32_t val_pcie_ide_stream_shared(uint32_t bdf);
/* Stream block numbers are local to each port; Stream ID is shared. */
/* IDE setup returns PASS, ERR, or SKIP when the RP backend is unsupported. */
uint32_t val_pcie_ide_establish_streams(uint32_t bdf, uint32_t rp_bdf,
                                        uint32_t ep_count, uint32_t rp_count,
                                        uint32_t stream_id, uint32_t rid);
uint32_t val_pcie_ide_establish(uint32_t bdf, uint32_t rp_bdf, uint32_t count,
                                uint32_t stream_id, uint32_t rid);

/* Nonzero xt_enable configures XT mode before locking and entering RUN. */
uint32_t
val_device_lock(uint32_t bdf, uint32_t xt_enable);

uint32_t
val_device_unlock(uint32_t bdf);

uint32_t
val_get_sel_str_status(uint32_t bdf, uint32_t str_cnt, uint32_t *str_status);

uint32_t
val_get_sel_str_status(uint32_t bdf, uint32_t str_cnt, uint32_t *str_status);

uint32_t
val_get_num_link_str(uint32_t bdf, uint32_t *num_link_streams);

uint32_t
val_get_link_str_status(uint32_t bdf, uint32_t link_index, uint32_t *str_status);

uint32_t
val_ide_program_rid_base_limit_valid(uint32_t bdf, uint32_t str_cnt,
                                     uint32_t base, uint32_t limit, uint32_t valid);

uint32_t
val_ide_program_stream_id(uint32_t bdf, uint32_t str_cnt,
                          uint32_t stream_id, uint32_t default_stream);

uint32_t
val_ide_set_sel_stream(uint32_t bdf, uint32_t str_cnt,
                       uint32_t control_mask, uint32_t value);

/* Set/clear one RP RMEDA_CTL2 lock bit through Root PAS; count starts at 1. */
uint32_t
val_ide_set_sel_stream_lock(uint32_t rp_bdf, uint32_t count, uint32_t lock);

uint32_t
val_ide_program_address_range(uint32_t bdf, uint32_t str_cnt,
                              uint64_t base, uint64_t limit, uint32_t valid);

uint32_t
val_ide_get_num_sel_str(uint32_t bdf, uint32_t *num_sel_str);

/* Query IDE XT support for either an endpoint or a Root Port. */
uint32_t val_ide_get_xt_support(uint32_t bdf, uint32_t *xt_supported);



uint32_t
val_ide_establish_stream(uint32_t bdf, uint32_t count, uint32_t stream_id, uint32_t base_limit);

uint32_t
val_register_get_num_entries(void);

uint32_t
val_intercnt_sec_prpty_check(uint64_t *register_entry_info);

#define VAL_INTERCONNECT_RESTORE_FAILED 2u
#define VAL_INTERCONNECT_INDETERMINATE  3u

uint32_t
val_rmsd_write_protect_check(uint64_t pa,
                             uint32_t new_value,
                             uint32_t original_value);

/* Also require Root/Realm readback to match new_value in every write_mask bit.
 * A zero mask retains the existing check that at least one bit changes.
 * Both APIs restore through Root PAS and verify the original value after each
 * write attempt, including on error, and stop on any failure.
 */
uint32_t
val_rmsd_write_protect_check_masked(uint64_t pa,
                                    uint32_t new_value,
                                    uint32_t original_value,
                                    uint32_t write_mask);
/* Byte-sized test for CXL configuration controls adjacent to RW1C status. */
uint32_t
val_rmsd_write_protect_check_byte(uint64_t pa,
                                  uint8_t new_value,
                                  uint8_t original_value);

uint32_t da_tee_io_capability_entry(uint32_t num_pe);
uint32_t da_rootport_ide_features_entry(uint32_t num_pe);
uint32_t da_attribute_rmeda_ctl_registers_entry(uint32_t num_pe);
uint32_t da_p2p_btw_2_tdisp_devices_entry(uint32_t num_pe);
uint32_t da_outgoing_request_with_ide_tbit_entry(uint32_t num_pe);
uint32_t da_incoming_request_ide_sec_locked_entry(uint32_t num_pe);
uint32_t da_ctl_regs_rmsd_write_protect_property_entry(uint32_t num_pe);
uint32_t da_ide_state_tdisp_disable_entry(uint32_t num_pe);
uint32_t da_selective_ide_register_property_entry(uint32_t num_pe);
uint32_t da_rootport_tdisp_disabled_entry(uint32_t num_pe);
uint32_t da_rootport_outgoing_tlp_ide_stream_entry(uint32_t num_pe);
uint32_t da_autonomous_rootport_request_ns_pas_entry(uint32_t num_pe);
uint32_t da_incoming_request_ide_non_sec_unlocked_entry(uint32_t num_pe);
uint32_t da_rciep_ide_tbit_from_pas_entry(uint32_t num_pe);
uint32_t da_rciep_requester_smmu_id_derivation_entry(uint32_t num_pe);
uint32_t da_rp_ide_tbit_from_pas_entry(uint32_t num_pe);
uint32_t da_rmsd_write_detect_property_entry(uint32_t num_pe);
uint32_t da_rootport_write_full_protect_property_entry(uint32_t num_pe);
uint32_t da_rootport_implements_rmeda_dvsec_entry(uint32_t num_pe);
uint32_t da_rootport_write_protect_property_entry(uint32_t num_pe);
uint32_t da_interconnect_regs_rmsd_protected_entry(uint32_t num_pe);
uint32_t da_rjxrng_request_attributes_entry(uint32_t num_pe);
uint32_t da_smmu_xt_rootport_consistency_entry(uint32_t num_pe);

#endif
