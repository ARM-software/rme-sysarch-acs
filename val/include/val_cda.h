/** @file
 * Copyright (c) 2026, Arm Limited or its affiliates. All rights reserved.
 * SPDX-License-Identifier : Apache-2.0
 *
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

#ifndef __RME_ACS_CDA_H__
#define __RME_ACS_CDA_H__

#include "val_cxl.h"

typedef struct {
  uint32_t decoder_index;
  uint32_t host_index;
  uint32_t root_index;
  uint32_t root_bdf;
  uint32_t endpoint_index;
  uint32_t endpoint_bdf;
  uint64_t window_base;
  uint64_t window_size;
  CXL_DECODER_STATE host_decoder;
  CXL_DECODER_STATE endpoint_decoder;
  uint32_t rmecda_ctl1_orig;
  uint32_t rmecda_ctl1_valid;
  uint32_t rmecda_cap_base;
  uint64_t rmecda_cfg_va;
} VAL_CDA_DCM_WINDOW_CONTEXT;

uint32_t cda_rjzqcp_reset_transition_entry(uint32_t num_pe);
uint32_t cda_rydsyl_d2h_sec_sid_rid_entry(uint32_t num_pe);
uint32_t cda_rdmspt_rid_range_check_entry(uint32_t num_pe);
uint32_t cda_rkrcwk_host_side_gpc_entry(uint32_t num_pe);
uint32_t cda_rshrmn_coherent_link_topology_entry(uint32_t num_pe);
uint32_t cda_rqwnbn_error_poison_response_entry(uint32_t num_pe);
uint32_t cda_rhttnb_dirty_snoop_blocked_entry(uint32_t num_pe);
uint32_t cda_rlmflx_config_unlocked_invalidate_entry(uint32_t num_pe);
uint32_t cda_rwfylw_dev_prop_lock_entry(uint32_t num_pe);
uint32_t cda_rfzbmw_external_dcm_ide_gate_entry(uint32_t num_pe);
uint32_t cda_rwwbpm_internal_dcm_run_gate_entry(uint32_t num_pe);
uint32_t cda_rqrmsc_dcm_ats_dependency_entry(uint32_t num_pe);
uint32_t cda_rfrfjg_tdi_snoop_access_entry(uint32_t num_pe);
uint32_t cda_rvhzcr_external_pas_check_entry(uint32_t num_pe);
uint32_t cda_ryjvjr_ats_te_pas_entry(uint32_t num_pe);
uint32_t cda_rshsxk_d2h_gpc_dpt_entry(uint32_t num_pe);
uint32_t cda_rjsyps_d2h_snp_range_entry(uint32_t num_pe);
uint32_t cda_rnsmgt_dependent_coverage_entry(uint32_t num_pe);
uint32_t cda_rstqhs_unknown_snoop_filter_entry(uint32_t num_pe);
uint32_t cda_rvpkvf_tdi_state_independent_entry(uint32_t num_pe);
uint32_t cda_rhdxtm_dcm_scrub_entry(uint32_t num_pe);
uint32_t cda_rdrvtk_d2h_mecid_entry(uint32_t num_pe);
uint32_t cda_rnvwmc_device_interface_support_entry(uint32_t num_pe);

uint32_t val_cda_find_downstream_chi_c2c_exerciser_endpoint(uint32_t root_bdf,
                                                            uint32_t *endpoint_bdf_out);
uint32_t val_cda_find_downstream_chi_c2c_endpoint(uint32_t root_bdf,
                                                  uint32_t *endpoint_bdf_out);
uint32_t val_cda_is_downstream_chi_c2c_endpoint(const CXL_COMPONENT_ENTRY *entry,
                                                uint32_t root_bdf,
                                                uint32_t secondary_bus,
                                                uint32_t subordinate_bus);
uint32_t val_cda_select_dcm_page(uint64_t window_base,
                                 uint64_t window_size,
                                 uint64_t *page_out);
uint32_t val_cda_set_link_stream_lock(uint64_t cfg_va,
                                      uint32_t rmecda_cap_base,
                                      uint32_t ctl1_template,
                                      uint32_t lock);
uint32_t val_cda_program_rid_range(uint64_t cfg_va,
                                   uint32_t rmecda_cap_base,
                                   uint32_t ctl3_template,
                                   uint32_t ctl4_template,
                                   uint32_t rid_base,
                                   uint32_t rid_limit,
                                   uint32_t rid_range_valid);
uint32_t val_cda_tdi_snoop_attempt(uint32_t endpoint_bdf,
                                    uint64_t target_hpa,
                                   uint32_t access_pas,
                                   uint32_t *result);
uint32_t val_cda_host_snoop_prepare(uint32_t root_bdf, uint32_t endpoint_bdf,
                                    uint64_t permitted_hpa, uint64_t unknown_hpa);
uint32_t val_cda_host_snoop_trigger(uint32_t endpoint_bdf, uint64_t target_hpa);
uint32_t val_cda_host_snoop_restore(uint32_t endpoint_bdf);
uint32_t val_cda_seed_realm_cache_line(uint64_t target_hpa,
                                       volatile uint64_t *realm_alias,
                                       uint64_t value);
uint32_t val_cda_prepare_realm_dma_mapping(
                                       uint32_t endpoint_bdf,
                                       uint64_t realm_base,
                                       uint64_t realm_length,
                                       uint64_t ns_pa,
                                       uint64_t page_size,
                                       smmu_master_attributes_t *master,
                                       pgt_descriptor_t *pgt_desc);
uint32_t val_cda_dma_recovery_required(void);
void val_cda_retain_dma_state(uint32_t endpoint_bdf);
uint32_t val_cda_quiesce_dma(uint32_t endpoint_bdf);
uint32_t val_cda_release_dma_mapping(uint32_t endpoint_bdf,
                                      smmu_master_attributes_t *master,
                                      pgt_descriptor_t *pgt_desc,
                                      uint32_t realm);
uint32_t val_cda_populate_realm_device_cache_line(
                                       uint32_t endpoint_bdf,
                                       volatile uint64_t *realm_alias,
                                       uint64_t dcm_hpa,
                                       uint8_t *verify_va,
                                       uint64_t verify_pa,
                                       uint64_t seed_value,
                                       uint32_t page_size);
uint32_t val_cda_prepare_dcm_window(uint32_t decoder_index,
                                    VAL_CDA_DCM_WINDOW_CONTEXT *context);
uint32_t val_cda_prepare_dcm_window_with_dev_props(
                                    uint32_t decoder_index,
                                    uint32_t required_dev_properties,
                                    VAL_CDA_DCM_WINDOW_CONTEXT *context);
uint32_t val_cda_prepare_dcm_window_from_root_index(
                                    uint32_t decoder_index,
                                    uint32_t required_dev_properties,
                                    uint32_t start_root_index,
                                    VAL_CDA_DCM_WINDOW_CONTEXT *context);
uint32_t val_cda_prepare_generic_dcm_window(
                                    uint32_t decoder_index,
                                    VAL_CDA_DCM_WINDOW_CONTEXT *context);
uint32_t val_cda_prepare_generic_dcm_window_from_root_index(
                                    uint32_t decoder_index,
                                    uint32_t start_root_index,
                                    VAL_CDA_DCM_WINDOW_CONTEXT *context);
uint32_t val_cda_restore_dcm_window(VAL_CDA_DCM_WINDOW_CONTEXT *context);

#endif
