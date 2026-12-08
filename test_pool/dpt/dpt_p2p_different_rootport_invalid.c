/** @file
 * Copyright (c) 2025-2026, Arm Limited or its affiliates. All rights reserved.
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
#include "val/include/val.h"
#include "val/include/val_interface.h"
#include "val/include/val_smmu.h"
#include "val/include/val_dpt.h"
#include "val/include/val_da.h"
#include "val/include/val_exerciser.h"
#include "val/include/val_memory.h"
#include "val/include/val_iovirt.h"
#include "val/include/val_pgt.h"
#include "val/include/val_pcie.h"
#include "val/include/val_pe.h"
#include "val/include/val_el32.h"

#define TEST_NAME  "dpt_p2p_different_rootport_invalid"
#define TEST_DESC  "TDI DPT Check - P2P Different RP - Invalid Access      "
#define TEST_RULE  "RQRMPD"

#define TEST_DATA_NUM_PAGES 1
#define TEST_DATA 0xAB

static
uint32_t
get_target_exer_bdf(uint32_t req_rp_bdf, uint32_t *tgt_e_bdf,
                    uint32_t *tgt_rp_bdf, uint64_t *bar_base, uint32_t *tgt_instance)
{

  uint32_t erp_bdf;
  uint32_t e_bdf;
  uint32_t instance;
  uint32_t req_rp_ecam_index;
  uint32_t erp_ecam_index;
  uint32_t status;

  instance = val_exerciser_get_info(EXERCISER_NUM_CARDS);

  while (instance-- != 0)
  {
      /* if init fail moves to next exerciser */
      if (val_exerciser_init(instance))
          continue;

      e_bdf = val_exerciser_get_bdf(instance);

      /* Read e_bdf BAR Register to get the Address to perform P2P */
      /* If No BAR Space, continue */
      val_pcie_get_mmio_bar(e_bdf, bar_base);
      if (*bar_base == 0)
          continue;

      /* Get RP of the exerciser */
      if (val_pcie_get_rootport(e_bdf, &erp_bdf))
          continue;

      if (req_rp_bdf != erp_bdf)
      {
          status = val_pcie_get_ecam_index(req_rp_bdf, &req_rp_ecam_index);
          if (status)
          {
             val_print(ACS_PRINT_ERR,
                       " Error Ecam index for req RP BDF: 0x%x", req_rp_bdf);
             goto clean_fail;
          }

          status = val_pcie_get_ecam_index(erp_bdf, &erp_ecam_index);
          if (status)
          {
             val_print(ACS_PRINT_ERR, " Error Ecam index for tgt RP BDF: 0x%x", erp_bdf);
             goto clean_fail;
          }

          /* Separate table entries can describe the same ECAM region. */
          if ((val_pcie_get_info(PCIE_INFO_ECAM, req_rp_ecam_index) !=
               val_pcie_get_info(PCIE_INFO_ECAM, erp_ecam_index)) ||
              (val_pcie_get_info(PCIE_INFO_SEGMENT, req_rp_ecam_index) !=
               val_pcie_get_info(PCIE_INFO_SEGMENT, erp_ecam_index)))
              continue;

          *tgt_e_bdf = e_bdf;
          *tgt_rp_bdf = erp_bdf;

          /* Enable Bus Master Enable */
          val_pcie_enable_bme(e_bdf);
          /* Enable Memory Space Access */
          val_pcie_enable_msa(e_bdf);

          *tgt_instance = instance;

          return ACS_STATUS_PASS;
      }
  }

clean_fail:
  /* Return failure if No Such Exerciser Found */
  *tgt_e_bdf = 0;
  *tgt_rp_bdf = 0;
  *bar_base = 0;
  return ACS_STATUS_FAIL;
}

static
void
payload(void)
{
  uint32_t ide_unsupported = 0;
  uint32_t dpt_entry_active;
  uint32_t pe_index;
  uint32_t instance, num_exercisers;
  uint32_t bdf, rp_bdf, da_cap_base, cap_base;
  uint32_t dma_len, test_data_blk_size;
  uint32_t status, reg_value;
  uint32_t ats_changed, ats_capability, saved_ats_control;
  uint32_t count;
  uint32_t ide_active, target_ide_count;
  void *dram_buf_in_virt;
  uint64_t va1;
  uint32_t test_fail = 0, test_skip = 1;
  uint32_t sel_str_lock_bit;
  uint32_t stream_id;
  uint32_t pgt_attr_el3;
  uint64_t cfg_addr;
  uint32_t str_index;
  uint32_t device_id, its_id;
  uint32_t page_size = val_memory_page_size();
  smmu_master_attributes_t master;
  memory_region_descriptor_t mem_desc_array[3], *mem_desc;
  pgt_descriptor_t pgt_desc;
  uint32_t rlm_mapped, cleanup_failed;
  VAL_DPT_GPT_STATE dram_gpt;
  VAL_DPT_GPT_STATE bar_gpt;
  uint64_t translated_addr, m_vir_addr, bar_buf_in_phys, dram_buf_in_phys;
  uint32_t tgt_e_bdf, tgt_rp_bdf, tgt_instance;
  uint64_t tgt_bar_base, tgt_bar_size;
  uint32_t index;
  uint32_t acs_data;
  uint32_t acs_changed, acs_capability, saved_acs_control;

  pe_index = val_pe_get_index_mpid(val_pe_get_mpid());

  test_data_blk_size = page_size * TEST_DATA_NUM_PAGES;
  dma_len = test_data_blk_size / 2;

  num_exercisers = val_exerciser_get_info(EXERCISER_NUM_CARDS);
  if (num_exercisers == 0)
  {
    val_print(ACS_PRINT_WARN, " No exerciser cards discovered", 0);
    val_set_status(pe_index, "SKIP", 01);
    return;
  }

  /* Initialize DMA master and memory descriptors */
  val_memory_set(&master, sizeof(master), 0);
  val_memory_set(mem_desc_array, sizeof(mem_desc_array), 0);
  mem_desc = &mem_desc_array[0];

  /* Map the Pointers in EL3 as NS Access PAS so that EL3 can access this struct pointers */
  pgt_attr_el3 = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE) |
                                 PGT_ENTRY_AP_RW | PAS_ATTR(NONSECURE_PAS));
  if (val_add_mmu_entry_el3((uint64_t)(&pgt_desc), (uint64_t)(&pgt_desc), pgt_attr_el3))
  {
      val_print(ACS_PRINT_ERR, " Failed to add MMU entry for pgt_desc", 0);
      val_set_status(pe_index, "FAIL", 01);
      return;
  }

  if (val_add_mmu_entry_el3((uint64_t)(&master), (uint64_t)(&master), pgt_attr_el3))
  {
      val_print(ACS_PRINT_ERR, " Failed to add MMU entry for master", 0);
      val_set_status(pe_index, "FAIL", 02);
      return;
  }

  if (val_add_mmu_entry_el3((uint64_t)(mem_desc), (uint64_t)(mem_desc), pgt_attr_el3))
  {
      val_print(ACS_PRINT_ERR, " Failed to add MMU entry for mem_desc", 0);
      val_set_status(pe_index, "FAIL", 03);
      return;
  }

  for (instance = 0; instance < num_exercisers; ++instance)
  {
      pgt_desc.pgt_base = 0;
      ats_changed = 0;
      acs_changed = 0;
      rlm_mapped = 0;
      dram_gpt.saved = 0;
      bar_gpt.saved = 0;
      dram_buf_in_virt = NULL;
      dpt_entry_active = 0;
      ide_active = 0;
      target_ide_count = 0;
      /* if init fail moves to next exerciser */
      if (val_exerciser_init(instance))
          continue;

      bdf = val_exerciser_get_bdf(instance);
      val_print(ACS_PRINT_TEST, " Exerciser BDF - 0x%x", bdf);
      if (val_dpt_wait_for_dma(instance) != ACS_STATUS_PASS)
      {
          val_set_status(pe_index, "FAIL", 06);
          return;
      }

      /* Get the RP of the exerciser */
      if (val_pcie_get_rootport(bdf, &rp_bdf))
          continue;

      /* Check for DA Capability */
      if (val_pcie_find_da_capability(rp_bdf, &da_cap_base) != PCIE_SUCCESS)
      {
          val_print(ACS_PRINT_ERR,
                        " PCIe DA DVSEC capability not present,bdf 0x%x", bdf);
          continue;
      }

      /* If ATS Capability Not Present, Skip. */
      if (val_pcie_find_capability(bdf, PCIE_ECAP, ECID_ATS, &cap_base) != PCIE_SUCCESS)
            continue;


      if (get_target_exer_bdf(rp_bdf, &tgt_e_bdf, &tgt_rp_bdf, &tgt_bar_base, &tgt_instance))
      {
          val_print(ACS_PRINT_ERR, " No Exerciser found on the diff RP, BDF 0x%x", bdf);
          continue;
      }

      if (tgt_bar_base == 0)
          continue;

      tgt_bar_base &= ~(uint64_t)0xfu;
      if (val_pcie_get_bar_index(tgt_e_bdf, tgt_bar_base, &index))
      {
          val_print(ACS_PRINT_ERR, " Bar index not found for bdf: 0x%x", tgt_e_bdf);
          val_print(ACS_PRINT_ERR, " Target BAR address: 0x%llx", tgt_bar_base);
          test_fail++;
          continue;
      }


      /* Size both DWORDs of a 64-bit BAR and restore the BAR and decode state. */
      if (val_pcie_get_memory_bar_size(tgt_e_bdf, index, &tgt_bar_size))
      {
          val_print(ACS_PRINT_ERR, " Target BAR size probe failed, BDF: 0x%x", tgt_e_bdf);
          test_fail++;
          continue;
      }

      /* Clear only the target range used by this iteration. */
      dma_len = (tgt_bar_size < test_data_blk_size / 2u) ?
                  (uint32_t)tgt_bar_size : test_data_blk_size / 2u;
      if (!dma_len || (dma_len % sizeof(uint32_t)))
      {
          val_print(ACS_PRINT_ERR, " Invalid peer BAR transfer length %u", dma_len);
          test_fail++;
          continue;
      }

      val_memory_set((void *)tgt_bar_base, dma_len, 0);

      test_skip = 0;

      /* Enable RMEDA_CTL1.TDISP_EN*/
      if (val_pcie_enable_tdisp(rp_bdf))
      {
          val_print(ACS_PRINT_ERR, " Unable to set tdisp_en for BDF: 0x%x", rp_bdf);
          test_fail++;
          continue;
      }

      /* Enable RMEDA_CTL1.TDISP_EN*/
      if (val_pcie_enable_tdisp(tgt_rp_bdf))
      {
          val_print(ACS_PRINT_ERR, " Unable to set tdisp_en for BDF: 0x%x", rp_bdf);
          test_fail++;
          goto ide_cleanup;
      }

      /* Establish IDE Stream between RP and Exerciser EP */
      count = 1;
      stream_id = val_generate_stream_id();

      /* Establish SPDM and matching EP/RP keys before enabling IDE. */
      status = val_pcie_ide_establish(bdf, rp_bdf, count, stream_id,
                                      PCIE_CREATE_BDF_PACKED(bdf));
      if (status == ACS_STATUS_SKIP)
      {
          ide_unsupported = 1;
          goto ide_cleanup;
      }

      if (status)
      {
          val_print(ACS_PRINT_ERR, " Failed to establish stream for bdf: 0x%x", bdf);
          test_fail++;
          goto ide_cleanup;
      }

      ide_active = 1;

      val_pcie_read_cfg(rp_bdf, da_cap_base + RMEDA_CTL2, &reg_value);
      val_print(ACS_PRINT_DEBUG, " RMEDA_CTL2 before write = 0x%llx", reg_value);

      /* Lock the corresponding Selective IDE register block in RMEDA_CTL2 register */
      str_index = count - 1;
      sel_str_lock_bit = 1 << (str_index % 32);
      val_print(ACS_PRINT_DEBUG, " Sel steam lock bit: 0x%lx", sel_str_lock_bit);

      /* Map the configuration address before writing from root as ROOT PAS */
      va1 = val_get_free_va(val_get_min_tg());
      cfg_addr = val_pcie_get_bdf_config_addr(rp_bdf);
      pgt_attr_el3 = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE)
                          | GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW | PAS_ATTR(ROOT_PAS));
      if (val_add_mmu_entry_el3(va1, cfg_addr, pgt_attr_el3))
      {
          val_print(ACS_PRINT_ERR,
                    " Failed to add MMU entry for cfg_addr: 0x%lx", cfg_addr);
          test_fail++;
          goto ide_cleanup;
      }

      shared_data->num_access = 1;
      shared_data->shared_data_access[0].addr = va1 + da_cap_base + RMEDA_CTL2;
      shared_data->shared_data_access[0].data = sel_str_lock_bit;
      shared_data->shared_data_access[0].access_type = WRITE_DATA;
      if (val_pe_access_mut_el3())
      {
          val_print(ACS_PRINT_ERR,
            " Failed to write RMEDA_CTL2 with sel_str_lock_bit: 0x%lx", sel_str_lock_bit);
          test_fail++;
          goto ide_cleanup;
      }

      val_pcie_read_cfg(rp_bdf, da_cap_base + RMEDA_CTL2, &reg_value);
      val_print(ACS_PRINT_DEBUG, " RMEDA_CTL2 after write = 0x%llx", reg_value);

      /* Transition the EP to TDISP RUN state */
      if (val_device_lock(bdf, 0u))
      {
          val_print(ACS_PRINT_ERR, " Failed to lock the device: 0x%lx", bdf);
          test_fail++;
          goto ide_cleanup;
      }

      /* Secure the target before exercising either valid or invalid DPT access. */
      status = val_dpt_ide_setup_target(tgt_e_bdf, tgt_rp_bdf, rp_bdf,
                                tgt_bar_base, tgt_bar_size, &target_ide_count);
      if (status == ACS_STATUS_SKIP)
      {
          ide_unsupported = 1;
          goto ide_cleanup;
      }

      if (status)
      {
          val_print(ACS_PRINT_ERR, " Failed to establish target IDE, BDF: 0x%x", tgt_e_bdf);
          test_fail++;
          goto ide_cleanup;
      }

      /* Enable ATS only after target and IDE setup checks have succeeded. */
      if (val_pcie_find_capability(bdf, PCIE_ECAP, ECID_ATS, &ats_capability) ||
          val_pcie_read_cfg(bdf, ats_capability + ATS_CTRL, &saved_ats_control))
      {
          test_fail++;
          goto ide_cleanup;
      }

      ats_changed = 1;
      val_pcie_write_cfg(bdf, ats_capability + ATS_CTRL,
                         saved_ats_control | ATS_CACHING_EN);

      /* Read the ACS Capability */
      if (val_pcie_find_capability(rp_bdf, PCIE_ECAP, ECID_ACS, &cap_base) == PCIE_SUCCESS)
      {
          acs_capability = cap_base;
          if (val_pcie_read_cfg(rp_bdf, cap_base + ACSCR_OFFSET, &acs_data))
          {
              test_fail++;
              goto ide_cleanup;
          }

          saved_acs_control = acs_data;
          acs_changed = 1;
          val_pcie_write_cfg(rp_bdf, cap_base + ACSCR_OFFSET, acs_data | (1 << ACSP2PRR_SHIFT));
      }

      /* Resolve the requester before GPT updates so failure cleanup can
       * restore both the GPT and this SMMU's cached view.
       */
      master.smmu_index = val_iovirt_get_rc_smmu_index(PCIE_EXTRACT_BDF_SEG(bdf),
                                                     PCIE_CREATE_BDF_PACKED(bdf));
      if (master.smmu_index == ACS_INVALID_INDEX ||
          val_smmu_enable(master.smmu_index) ||
          val_iovirt_get_device_info(PCIE_CREATE_BDF_PACKED(bdf),
                                     PCIE_EXTRACT_BDF_SEG(bdf), &device_id,
                                     &master.streamid, &its_id))
      {
          val_print(ACS_PRINT_ERR, " Failed to configure requester SMMU, BDF 0x%x", bdf);
          test_fail++;
          goto ide_cleanup;
      }

      bar_buf_in_phys = (uint64_t)val_memory_virt_to_phys((void *)tgt_bar_base);

      /* Create a buffer of size TEST_DMA_SIZE in DRAM */
      dram_buf_in_virt = val_memory_alloc_pages(TEST_DATA_NUM_PAGES);
      if (dram_buf_in_virt == NULL)
      {
          val_print(ACS_PRINT_ERR, " DMA buffer allocation failed", 0);
          test_fail++;
          goto free_mem;
      }

      dram_buf_in_phys = (uint64_t)val_memory_virt_to_phys(dram_buf_in_virt);

      /* Save the GPI before allowing the Realm DMA prerequisite. */
      if (val_dpt_allow_gpt(dram_buf_in_phys, &dram_gpt))
      {
          val_print(ACS_PRINT_ERR,
            " Failed to add GPT entry for PA 0x%llx", dram_buf_in_phys);
          test_fail++;
          goto free_mem;
      }

      /* ATS to the peer must pass GPC before DPT denial is tested. */
      if (val_dpt_allow_gpt(bar_buf_in_phys, &bar_gpt))
      {
          val_print(ACS_PRINT_ERR,
                    " Failed to add GPT entry for peer BAR PA 0x%llx", bar_buf_in_phys);
          test_fail++;
          goto free_mem;
      }

      pgt_attr_el3 = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE)
                        | GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW | PAS_ATTR(REALM_PAS));

      if (val_add_mmu_entry_el3((uint64_t)dram_buf_in_virt,
                                dram_buf_in_phys, pgt_attr_el3))
      {
          val_print(ACS_PRINT_ERR, " Failed to add MMU entry for dram_buf_in_virt: 0x%llx",
                    (uint64_t)dram_buf_in_virt);
          test_fail++;
          goto free_mem;
      }

      if (val_add_mmu_entry_el3(tgt_bar_base, bar_buf_in_phys, pgt_attr_el3))
      {
          val_print(ACS_PRINT_ERR,
            " Failed to add MMU entry for tgt_bar_base: 0x%llx", (uint64_t)tgt_bar_base);
          test_fail++;
          goto free_mem;
      }

      /* Set the buffer to value 0 */
      if (val_memory_set_el3(dram_buf_in_virt, dma_len, 0))
      {
          val_print(ACS_PRINT_ERR,
                    " Failed to set memory to 0 for instance %4x", instance);
          test_fail++;
          goto free_mem;
      }

      val_pe_cache_clean_invalidate_range((uint64_t)dram_buf_in_virt, (uint64_t)(dma_len));

      /* Set the input buffer with the Test Data */
      if (val_memory_set_el3(dram_buf_in_virt, dma_len, TEST_DATA))
      {
        val_print(ACS_PRINT_ERR, " Failed to set memory to 0 for instance %4x", instance);
        test_fail++;
        goto free_mem;
      }

      val_pe_cache_clean_invalidate_range((uint64_t)dram_buf_in_virt, (uint64_t)(dma_len));

      mem_desc->virtual_address = (uint64_t)dram_buf_in_virt;
      mem_desc->physical_address = (uint64_t)dram_buf_in_phys;
      mem_desc->length = test_data_blk_size;
      mem_desc->attributes = PGT_STAGE2_AP_RW;

      mem_desc[1].virtual_address = (uint64_t)tgt_bar_base;
      mem_desc[1].physical_address = (uint64_t)bar_buf_in_phys;
      mem_desc[1].length = tgt_bar_size;
      mem_desc[1].attributes = PGT_STAGE2_AP_RW;

      /* Update the requester SMMU's GPT view before issuing ATS. */
      if (val_smmu_gpt_invalidate_el3(&master))
      {
          val_print(ACS_PRINT_ERR, " Failed to invalidate SMMU GPT cache for stream 0x%lx",
                    master.streamid);
          test_fail++;
          goto free_mem;
      }

      /* Get the VTTBR_EL2 and VTCR_EL2, populate them if they aren't already */
      if (val_pe_get_vtcr(&pgt_desc.vtcr))
      {
          val_print(ACS_PRINT_ERR, " Failed to get the VTCR", 0);
          test_fail++;
          goto free_mem;
      }

      /* Need to know input and output address sizes before creating page table */
      pgt_desc.ias = val_smmu_get_info(SMMU_IN_ADDR_SIZE, master.smmu_index);
      if ((pgt_desc.ias) == 0) {
          val_print(ACS_PRINT_ERR,
                          " Input address size of SMMU %d is 0", master.smmu_index);
          test_fail++;
          goto free_mem;
      }

      pgt_desc.oas = val_smmu_get_info(SMMU_OUT_ADDR_SIZE, master.smmu_index);
      if ((pgt_desc.oas) == 0) {
          val_print(ACS_PRINT_ERR,
                          " Output address size of SMMU %d is 0", master.smmu_index);
          test_fail++;
          goto free_mem;
      }

      /* Set pgt_desc.pgt_base to NULL to create new translation table, val_realm_pgt_create
         will update pgt_desc.pgt_base to point to created translation table */
      pgt_desc.pgt_base = (uint64_t) NULL;
      if (val_rlm_pgt_create(mem_desc, &pgt_desc))
      {
          val_print(ACS_PRINT_ERR,
            " Failed to create page table for instance %4x", instance);
          test_fail++;
          goto free_mem;
      }

      /* Write pgt_base to the VTTBR register so that EL3 can update while programming STE */
      val_pe_reg_write(VTTBR, pgt_desc.pgt_base);

      /* Enable the stage2 mapping for Realm SMMU Transaction */
      master.stage2 = 1;
      val_print(ACS_PRINT_DEBUG, " Stream ID: 0x%lx", master.streamid);

      /* Configure the SMMU tables for this exerciser to use this page table
         for VA to PA translations */
      if (val_smmu_rlm_map_el3(&master, &pgt_desc))
      {
          val_print(ACS_PRINT_ERR, " Failed to map SMMU for instance %4x", instance);
          test_fail++;
          goto free_mem;
      }

      rlm_mapped = 1;

      /* Send an ATS Translation Request for the VA */
      if (val_exerciser_set_param(DMA_ATTRIBUTES, (uint64_t)tgt_bar_base, dma_len, instance))
      {
          val_print(ACS_PRINT_ERR, " ATS DMA attributes setting failure %4x", instance);
          test_fail++;
          goto free_mem;
      }

      if (val_exerciser_ops(ATS_TXN_REQ, (uint64_t)tgt_bar_base, instance))
      {
          val_print(ACS_PRINT_ERR, " ATS Translation Req Failed exerciser %4x", instance);
          test_fail++;
          goto free_mem;
      }

      /* Get ATS Translation Response */
      m_vir_addr = (uint64_t)tgt_bar_base;
      if (val_exerciser_get_param(ATS_RES_ATTRIBUTES, &translated_addr, &m_vir_addr, instance)) {
          val_print(ACS_PRINT_ERR, " ATS Response failure %4x", instance);
          test_fail++;
          goto free_mem;
      }

      /* Compare Translated Addr with Physical Address from the Mappings */
      val_print(ACS_PRINT_DEBUG, " The translated address obtained is: 0x%llx", translated_addr);
      if (translated_addr != bar_buf_in_phys) {
          val_print(ACS_PRINT_ERR, " ATS Translation failure %4x", instance);
          test_fail++;
          goto free_mem;
      }

      if (val_exerciser_set_param(DMA_ATTRIBUTES, (uint64_t)dram_buf_in_virt, dma_len, instance)) {
          val_print(ACS_PRINT_ERR, " DMA attributes setting failure %4x", instance);
          test_fail++;
          goto free_mem;
      }

      /* The source transfer is untranslated and must not inherit ATC state
       * from a previous test or exerciser iteration.
       */
      if (val_exerciser_set_param(CFG_TXN_ATTRIBUTES, TXN_ADDR_TYPE,
                                  AT_UNTRANSLATED, instance) ||
          val_exerciser_set_param(CFG_TXN_ATTRIBUTES, TXN_ATC_ENTRY,
                                  ATC_ENTRY_DISABLE, instance))
      {
          test_fail++;
          goto free_mem;
      }

      /* Trigger DMA from input buffer to exerciser memory */
      if (val_exerciser_ops(START_DMA, EDMA_TO_DEVICE, instance) !=
          EXERCISER_DMA_SUCCESS) {
          val_print(ACS_PRINT_ERR, " DMA did not complete with a usable result", 0);
          test_fail++;
          goto free_mem;
      }

      /* Mark before setup so every failure restores DPT permission. */
      dpt_entry_active = 1;
      if (val_dpt_check_denied_write(instance, master.smmu_index,
                                    tgt_bar_base, bar_buf_in_phys, dma_len,
                                    TEST_DATA, true) != ACS_STATUS_PASS)
      {
          test_fail++;
          goto free_mem;
      }

free_mem:
      if (val_dpt_wait_for_dma(instance) != ACS_STATUS_PASS)
      {
          val_set_status(pe_index, "FAIL", 06);
          return;
      }

      if (val_exerciser_set_param(CFG_TXN_ATTRIBUTES, TXN_ADDR_TYPE,
                                  AT_UNTRANSLATED, instance))
          test_fail++;

      if (val_exerciser_set_param(CFG_TXN_ATTRIBUTES, TXN_ATC_ENTRY,
                                  ATC_ENTRY_DISABLE, instance))
          test_fail++;

      val_exerciser_ops(ATS_INV_CACHE, 0, instance);

      if (val_pcie_find_capability(bdf, PCIE_ECAP, ECID_ATS, &cap_base) == PCIE_SUCCESS)
      {
          val_pcie_read_cfg(bdf, cap_base + ATS_CTRL, &reg_value);
          reg_value &= ATS_CACHING_DIS;
          val_pcie_write_cfg(bdf, cap_base + ATS_CTRL, reg_value);
      }

      if (pgt_desc.pgt_base &&
          ((rlm_mapped && val_smmu_rlm_unmap_el3(&master)) ||
           val_rlm_pgt_destroy(&pgt_desc)))
      {
          val_print(ACS_PRINT_ERR, " Failed to release Realm page table for instance %4x",
                    instance);
          test_fail++;
          /* Keep mapped buffers reserved when page-table teardown fails. */
          goto ide_cleanup;
      }

      if (dpt_entry_active)
      {
          /* Add DPT entry for the PA with Read Write Access */
          if (val_dpt_add_entry(bar_buf_in_phys,
                           ((((uint64_t)(master.smmu_index)) << 32) | DPT_RDWR_ACCESS_ENTRY)))
          {
              val_print(ACS_PRINT_ERR, " DPT entry add failure %4x", instance);
              test_fail++;
          }

          if (val_dpt_invalidate_all(((uint64_t)(master.smmu_index))))
          {
              val_print(ACS_PRINT_ERR, " DPT invalidate failure %4x", instance);
              test_fail++;
          }
      }

      if (val_pcie_find_capability(bdf, PCIE_ECAP, ECID_ATS, &cap_base) == PCIE_SUCCESS)
      {
          val_pcie_read_cfg(bdf, cap_base + ATS_CTRL, &reg_value);
          reg_value &= ATS_CACHING_DIS;
          val_pcie_write_cfg(bdf, cap_base + ATS_CTRL, reg_value);
      }


      /* Restore the target BAR mapping independently of buffer allocation. */
      pgt_attr_el3 = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE)
                     | GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW | PAS_ATTR(NONSECURE_PAS));
      if (val_add_mmu_entry_el3(tgt_bar_base, bar_buf_in_phys, pgt_attr_el3))
          test_fail++;

      if (val_dpt_restore_gpt(&bar_gpt, &master) != ACS_STATUS_PASS)
      {
          val_print(ACS_PRINT_ERR, " Failed to restore peer BAR GPT, instance %4x", instance);
          test_fail++;
      }

      /* A failed setup may reach cleanup before the DMA buffer is allocated. */
      if (dram_buf_in_virt != NULL)
      {
          cleanup_failed = 0;
          if (val_add_mmu_entry_el3((uint64_t)dram_buf_in_virt,
                                   dram_buf_in_phys, pgt_attr_el3))
              cleanup_failed = 1;
          else
          {
              if (val_memory_set_el3(dram_buf_in_virt, test_data_blk_size, 0))
                  cleanup_failed = 1;

              val_pe_cache_clean_invalidate_range((uint64_t)dram_buf_in_virt,
                                                  test_data_blk_size);
          }

          if (val_dpt_restore_gpt(&dram_gpt, &master) != ACS_STATUS_PASS)
              cleanup_failed = 1;

          if (cleanup_failed)
          {
              val_print(ACS_PRINT_ERR, " DMA buffer cleanup failed; keeping buffer reserved", 0);
              test_fail++;
          }
          else
          {
              val_memory_free_pages(dram_buf_in_virt, TEST_DATA_NUM_PAGES);
              dram_buf_in_virt = NULL;
          }
      }

ide_cleanup:
      /* Restore requester controls on setup failures as well as normal exits. */
      if (ats_changed)
      {
          val_exerciser_ops(ATS_INV_CACHE, 0, instance);
          val_pcie_write_cfg(bdf, ats_capability + ATS_CTRL, saved_ats_control);
      }

      if (acs_changed)
          val_pcie_write_cfg(rp_bdf, acs_capability + ACSCR_OFFSET, saved_acs_control);

      if (target_ide_count && val_dpt_ide_stop(tgt_e_bdf, tgt_rp_bdf, 1u, target_ide_count))
          test_fail++;

      if (ide_active && val_dpt_ide_stop(bdf, rp_bdf, count, count))
          test_fail++;

      if (val_pcie_disable_tdisp(rp_bdf))
          test_fail++;

      if (tgt_rp_bdf != rp_bdf && val_pcie_disable_tdisp(tgt_rp_bdf))
          test_fail++;

  }

  if (test_fail)
      val_set_status(pe_index, "FAIL", 05);
  else if (ide_unsupported || test_skip)
      val_set_status(pe_index, "SKIP", 01);
  else
      val_set_status(pe_index, "PASS", 01);

  return;

}

uint32_t
dpt_p2p_different_rootport_invalid_entry(uint32_t num_pe)
{
  num_pe = 1;
  uint32_t status = ACS_STATUS_FAIL;  //default value

  status = val_initialize_test(TEST_NAME, TEST_DESC, num_pe, TEST_RULE);

  /* This check is when user is forcing us to skip this test */
  if (status != ACS_STATUS_SKIP)
      val_run_test_payload(num_pe, payload, 0);

  /*get the result from all PE and check for failure */
  status = val_check_for_error(num_pe);

  val_report_status(0, "END");

  return  status;
}
