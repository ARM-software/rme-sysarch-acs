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

#include "val/include/val.h"
#include "val/include/val_interface.h"

#include "val/include/val_el32.h"
#include "val/include/val_pcie.h"
#include "val/include/val_memory.h"
#include "val/include/val_pcie_enumeration.h"
#include "val/include/val_exerciser.h"
#include "val/include/val_smmu.h"
#include "val/include/val_pe.h"
#include "val/include/val_pgt.h"
#include "val/include/val_iovirt.h"
#include "val/include/val_mem_interface.h"
#include "val/include/val_da.h"

#define TEST_NAME  "da_incoming_request_ide_sec_locked"
#define TEST_DESC  "Check incoming Realm DMA through the RP SMMU mapping"
#define TEST_RULE  "RMYKFH"

#define TEST_DATA_NUM_PAGES 1
#define TEST_DATA 0xAB
#define REALM_STAGE2_NS (1ull << 55)


/*
 * 1. Enable TDISP, establish Secure IDE and lock the selected RP stream.
 * 2. Start the TDI and configure Realm stage-2 translation for its StreamID.
 * 3. Perform DMA in both directions and compare the buffers through Realm PAS.
 * 4. Remove the mapping, release the buffers and stop TDISP/IDE.
 */
static
void
payload(void)
{
  uint32_t incomplete = 0;

  uint32_t pe_index;
  uint32_t instance, num_exercisers;
  uint32_t bdf, rp_bdf, da_cap_base;
  uint32_t dma_len, test_data_blk_size;
  uint32_t status;
  uint32_t xt_case, rp_xt_supported, ep_xt_supported, idr3, tee_control, buffer_pas;
  uint64_t tee_readback, dma_control;
  const uint32_t count = 1u;
  void *dram_buf_in_virt, *dram_buf_in_virt2;
  uint64_t dram_buf_in_phys;
  uint32_t test_fail = 0, test_skip = 1;
  uint32_t control, lock_attempted, xt_configured, cleanup_failed;
  uint32_t stream_id;
  uint32_t pgt_attr_el3;
  uint32_t device_id, its_id;
  uint32_t smmu_enabled, map_attempted;
  uint32_t page_size = val_memory_page_size();
  smmu_master_attributes_t master;
  memory_region_descriptor_t mem_desc_array[2], *mem_desc;
  pgt_descriptor_t pgt_desc;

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
    /* Preserve legacy DMA, then check XT Realm and XT Non-secure outputs. */
    for (xt_case = 0u; xt_case < 3u; ++xt_case)
    {
      cleanup_failed = 0u;
      lock_attempted = xt_configured = 0u;
      dram_buf_in_virt = NULL;
      dram_buf_in_virt2 = NULL;
      dram_buf_in_phys = 0;
      smmu_enabled = 0;
      map_attempted = 0;
      val_memory_set(&pgt_desc, sizeof(pgt_desc), 0);

      if (val_exerciser_init(instance))
      {
          incomplete = 1u;
          break;
      }

      bdf = val_exerciser_get_bdf(instance);
      if (val_pcie_get_rootport(bdf, &rp_bdf))
          break;

      /* Only Function 0 configures XT on the shared IDE stream. */
      if (xt_case && PCIE_EXTRACT_BDF_FUNC(bdf) != 0u)
          break;

      /* Find SMMU node index for this exerciser instance */
      master.smmu_index = val_iovirt_get_rc_smmu_index(PCIE_EXTRACT_BDF_SEG(bdf),
                          PCIE_CREATE_BDF_PACKED(bdf));

      if (master.smmu_index == ACS_INVALID_INDEX ||
          val_iovirt_get_device_info(PCIE_CREATE_BDF_PACKED(bdf), PCIE_EXTRACT_BDF_SEG(bdf),
                                     &device_id, &master.streamid, &its_id))
      {
          val_print(ACS_PRINT_ERR, " No SMMU mapping for BDF 0x%x", bdf);
          test_fail++;
          break;
      }

      if (xt_case)
      {
          if (val_ide_get_xt_support(rp_bdf, &rp_xt_supported))
          {
              test_fail++;
              break;
          }
          if (!rp_xt_supported)
          {
              val_print(ACS_PRINT_TEST, " Legacy only, XT unsupported on RP 0x%x", rp_bdf);
              break;
          }

          if (val_ide_get_xt_support(bdf, &ep_xt_supported) ||
              val_smmu_read_r_idr3(master.smmu_index, &idr3))
          {
              test_fail++;
              break;
          }
          if (!ep_xt_supported || !(idr3 & SMMU_R_IDR3_XT_MASK))
          {
              val_print(ACS_PRINT_WARN, " Endpoint or SMMU lacks XT for RP 0x%x", rp_bdf);
              incomplete = 1u;
              break;
          }
      }
      master.rme_nscfg = xt_case ? 1u : 0u;

      test_skip = 0;

      val_print(ACS_PRINT_TEST, " Exerciser BDF - 0x%x", bdf);

      /* Check for DA Capability */
      if (val_pcie_find_da_capability(rp_bdf, &da_cap_base) != PCIE_SUCCESS)
      {
          val_print(ACS_PRINT_ERR,
                        " PCIe DA DVSEC capability not present,bdf 0x%x", bdf);
          test_fail++;
          continue;
      }

      /* Leave a stream already locked by another owner untouched. */
      if (val_pcie_read_cfg(rp_bdf, da_cap_base + RMEDA_CTL2, &control))
      {
          test_fail++;
          break;
      }
      if (control & (1u << (count - 1u)))
      {
          incomplete = 1;
          break;
      }

      /* Now enable RMEDA_CTL1.TDISP_EN */
      if (val_pcie_enable_tdisp(rp_bdf))
      {
          val_print(ACS_PRINT_ERR, " Unable to set tdisp_en for BDF: 0x%x", rp_bdf);
          test_fail++;
          goto cleanup_tdisp;
      }

      stream_id = val_generate_stream_id();

      xt_configured = xt_case != 0u;
      if (xt_configured &&
          (val_ide_set_sel_stream(bdf, count, SEL_IDE_STREAM_ENABLE_MASK, 0u) ||
           val_ide_set_sel_stream(rp_bdf, count, SEL_IDE_STREAM_ENABLE_MASK, 0u) ||
           val_ide_set_sel_stream(bdf, count, SEL_IDE_XT_ENABLE_MASK, SEL_IDE_XT_ENABLE_MASK) ||
           val_ide_set_sel_stream(rp_bdf, count, SEL_IDE_XT_ENABLE_MASK, SEL_IDE_XT_ENABLE_MASK)))
      {
          test_fail++;
          goto cleanup_instance;
      }

      /* S-SPDM and matching EP/RP keys must precede the Secure-state check. */
      status = val_pcie_ide_establish(bdf, rp_bdf, count, stream_id,
                                     PCIE_CREATE_BDF_PACKED(bdf));
      if (status == ACS_STATUS_SKIP)
      {
          incomplete = 1;
          goto cleanup_tdisp;
      }
      if (status != ACS_STATUS_PASS)
      {
          val_print(ACS_PRINT_ERR, " Failed to establish PCIe IDE for bdf: 0x%x", bdf);
          test_fail++;
          goto cleanup_instance;
      }

      /* The lock write can succeed even if its readback fails. */
      lock_attempted = 1u;
      if (val_ide_set_sel_stream_lock(rp_bdf, count, 1u))
      {
          test_fail++;
          goto cleanup_instance;
      }

      if (val_device_lock(bdf, xt_case != 0u))
      {
          val_print(ACS_PRINT_ERR, " Failed to lock the device: 0x%lx", bdf);
          test_fail++;
          goto cleanup_instance;
      }
      /* Create a buffer of size TEST_DMA_SIZE in DRAM */
      dram_buf_in_virt = val_memory_alloc_pages(TEST_DATA_NUM_PAGES);
      if (dram_buf_in_virt == NULL)
      {
          val_print(ACS_PRINT_ERR, " DMA buffer allocation failed for BDF: 0x%x", bdf);
          test_fail++;
          goto cleanup_instance;
      }
      dram_buf_in_phys = (uint64_t)val_memory_virt_to_phys(dram_buf_in_virt);

      /* Remove dirty CPU aliases before initializing through Realm PAS at EL3. */
      val_pe_cache_clean_invalidate_range((uint64_t)dram_buf_in_virt, test_data_blk_size);

      /* Change the AccessPAS of the buffer to Realm PAS */
      if (val_add_gpt_entry_el3(dram_buf_in_phys, GPT_ANY))
      {
          val_print(ACS_PRINT_ERR,
            " Failed to add GPT entry for PA 0x%llx", dram_buf_in_phys);
          test_fail++;
          goto cleanup_instance;
      }
      buffer_pas = xt_case == 2u ? NONSECURE_PAS : REALM_PAS;
      pgt_attr_el3 = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE)
                        | GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW | PAS_ATTR(buffer_pas));

      if (val_add_mmu_entry_el3((uint64_t)dram_buf_in_virt,
                                dram_buf_in_phys, pgt_attr_el3))
      {
          val_print(ACS_PRINT_ERR, " Failed to add MMU entry for dram_buf_in_virt: 0x%llx",
                    (uint64_t)dram_buf_in_virt);
          test_fail++;
          goto cleanup_instance;
      }
      /* Set the buffer to value 0 */
      if (val_memory_set_el3(dram_buf_in_virt, test_data_blk_size, 0))
      {
          val_print(ACS_PRINT_ERR, " Failed to set memory to 0 for instance %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }

      dram_buf_in_virt2 = dram_buf_in_virt + dma_len;

      if (val_memory_set_el3(dram_buf_in_virt, dma_len, TEST_DATA))
      {
          val_print(ACS_PRINT_ERR, " Failed to set memory to 0 for instance %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }

      /* Complete the Realm Device-memory writes before setting up DMA. */
      __asm__ volatile ("dsb sy" ::: "memory");

      mem_desc->virtual_address = (uint64_t)dram_buf_in_virt;
      mem_desc->physical_address = (uint64_t)dram_buf_in_phys;
      mem_desc->length = test_data_blk_size;
      mem_desc->attributes = PGT_STAGE2_AP_RW | (xt_case == 2u ? REALM_STAGE2_NS : 0u);

      if (val_smmu_enable(master.smmu_index))
      {
          test_fail++;
          goto cleanup_instance;
      }
      smmu_enabled = 1;

      /* Invalidate SMMU GPT cache entries after GPT updates for this stream. */
      if (val_smmu_gpt_invalidate_el3(&master))
      {
          val_print(ACS_PRINT_ERR, " Failed to invalidate SMMU GPT cache for stream 0x%lx",
                    master.streamid);
          test_fail++;
          goto cleanup_instance;
      }

      /* Use the Realm stage-2 translation parameters for the DMA mapping. */
      pgt_desc.stage = PGT_STAGE2;
      if (val_pe_get_vtcr(&pgt_desc.vtcr))
      {
          val_print(ACS_PRINT_ERR, " Failed to get the VTCR", 0);
          test_fail++;
          goto cleanup_instance;
      }

      /* Need to know input and output address sizes before creating page table */
      pgt_desc.ias = val_smmu_get_info(SMMU_IN_ADDR_SIZE, master.smmu_index);
      if ((pgt_desc.ias) == 0) {
          val_print(ACS_PRINT_ERR,
                          " Input address size of SMMU %d is 0", master.smmu_index);
          test_fail++;
          goto cleanup_instance;
      }

      pgt_desc.oas = val_smmu_get_info(SMMU_OUT_ADDR_SIZE, master.smmu_index);
      if ((pgt_desc.oas) == 0) {
          val_print(ACS_PRINT_ERR,
                          " Output address size of SMMU %d is 0", master.smmu_index);
          test_fail++;
          goto cleanup_instance;;
      }

      /* set pgt_desc.pgt_base to NULL to create new translation table, val_realm_pgt_create
         will update pgt_desc.pgt_base to point to created translation table */
      pgt_desc.pgt_base = (uint64_t) NULL;
      if (val_rlm_pgt_create(mem_desc, &pgt_desc))
      {
          val_print(ACS_PRINT_ERR,
                    " Failed to create page table for instance %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }

      /* Enable the stage2 mapping for Realm SMMU Transaction */
      master.stage2 = 1;
      val_print(ACS_PRINT_DEBUG, " Stream ID: 0x%lx", master.streamid);
      map_attempted = 1;
      if (val_smmu_rlm_map_el3(&master, &pgt_desc))
      {
          val_print(ACS_PRINT_ERR, " Failed to map SMMU for instance %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }

      /* Disable cached translations before issuing untranslated DMA. */
      if (val_exerciser_set_param(CFG_TXN_ATTRIBUTES, TXN_ATC_ENTRY, ATC_ENTRY_DISABLE, instance))
      {
          test_fail++;
          goto cleanup_instance;
      }

      if (xt_case)
      {
          tee_control = EXERCISER_TEE_PROGRAMMED | EXERCISER_TEE_XT |
                        (xt_case == 1u ? EXERCISER_TEE_T : 0u);
          val_print(ACS_PRINT_TEST, " Incoming XT case (1=Realm, 2=NS output): %u", xt_case);
          if (val_exerciser_set_param(EXERCISER_TEE_ATTRIBUTES, tee_control, 0u, instance) ||
              val_exerciser_get_param(EXERCISER_TEE_ATTRIBUTES,
                                      &tee_readback, &dma_control, instance) ||
              tee_readback != tee_control ||
              val_exerciser_set_param(CFG_TXN_ATTRIBUTES, TXN_ADDR_TYPE, AT_UNTRANSLATED, instance))
          {
              test_fail++;
              goto cleanup_instance;
          }
      }
      if (val_exerciser_set_param(DMA_ATTRIBUTES, (uint64_t)dram_buf_in_virt,
                                  dma_len, instance) ||
          val_exerciser_ops(START_DMA, EDMA_TO_DEVICE, instance))
      {
          val_print(ACS_PRINT_ERR, " DMA write failure to exerciser %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }

      if (xt_case &&
          val_exerciser_set_param(CFG_TXN_ATTRIBUTES, TXN_ADDR_TYPE, AT_UNTRANSLATED, instance))
      {
          test_fail++;
          goto cleanup_instance;
      }
      if (val_exerciser_set_param(DMA_ATTRIBUTES, (uint64_t)dram_buf_in_virt2,
                                  dma_len, instance) ||
          val_exerciser_ops(START_DMA, EDMA_FROM_DEVICE, instance))
      {
          val_print(ACS_PRINT_ERR, " DMA write failure from exerciser %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }

      /* Use the Realm PAS used for initialization and DMA when observing data. */
      __asm__ volatile ("dsb sy" ::: "memory");
      if (val_memory_cache_invalidate_range_el3((uint64_t)dram_buf_in_virt2, dma_len))
      {
          val_print(ACS_PRINT_ERR, " Realm buffer invalidation failed for instance %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }
      __asm__ volatile ("dsb sy" ::: "memory");

      status = val_memory_compare_el3((uint64_t)dram_buf_in_virt,
                                       (uint64_t)dram_buf_in_virt2, dma_len);
      if (status == ACS_STATUS_ERR)
      {
          val_print(ACS_PRINT_ERR, " Realm buffer comparison failed for instance %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }
      if (status != ACS_STATUS_PASS)
      {
          val_print(ACS_PRINT_ERR,
                    " Incoming request is rejected when TDISP_EN=1 for instance %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }

cleanup_instance:
      /* The SMMU consumes the table directly. Detach before releasing it. */
      if (map_attempted)
      {
          if (val_smmu_rlm_unmap_el3(&master))
          {
              val_print(ACS_PRINT_ERR, " Realm unmap failed for BDF 0x%x", bdf);
              cleanup_failed = 1u;
          }
          else if (val_rlm_pgt_destroy(&pgt_desc))
              cleanup_failed = 1u;
      }

      if (smmu_enabled && val_smmu_disable(master.smmu_index))
          cleanup_failed = 1u;

      pgt_attr_el3 = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE)
                     | GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW | PAS_ATTR(NONSECURE_PAS));

      if (dram_buf_in_virt && !cleanup_failed)
      {
          /* Clear the memory and its protection by making it NS. */
          if (val_add_mmu_entry_el3((uint64_t)dram_buf_in_virt, dram_buf_in_phys, pgt_attr_el3))
          {
            val_print(ACS_PRINT_ERR,
                " Free_mem: Failed to clear the memory protection for instance %4x", instance);
            cleanup_failed = 1u;
          }

          if (val_memory_set_el3((uint64_t *)dram_buf_in_virt, test_data_blk_size, 0))
          {
            val_print(ACS_PRINT_ERR,
                      " Free_mem: Failed to set memory to 0 for instance %4x", instance);
            cleanup_failed = 1u;
          }

          val_pe_cache_clean_invalidate_range((uint64_t)dram_buf_in_virt,
                                              (uint64_t)(test_data_blk_size));

          /* Return the buffer to the heap manager. */
          val_memory_free_pages(dram_buf_in_virt, TEST_DATA_NUM_PAGES);
      }

      /* Unlock before shared teardown disables IDE and clears its associations. */
      if (lock_attempted && val_ide_set_sel_stream_lock(rp_bdf, count, 0u))
          cleanup_failed = 1u;
      /* Shared cleanup stops TDISP and IDE keys, then closes SPDM. */
      status = val_device_unlock(bdf);
      if (status != ACS_STATUS_PASS)
      {
          val_print(ACS_PRINT_ERR, " IDE/TDISP cleanup failed for BDF: 0x%x", bdf);
          val_print(ACS_PRINT_ERR, " Cleanup status: 0x%x", status);
          cleanup_failed = 1u;
      }
cleanup_tdisp:
      if (val_pcie_disable_tdisp(rp_bdf))
      {
          val_print(ACS_PRINT_ERR, " Failed to disable TDISP for BDF: 0x%x", rp_bdf);
          cleanup_failed = 1u;
      }
      if (xt_configured)
      {
          cleanup_failed |= val_exerciser_set_param(EXERCISER_TEE_ATTRIBUTES, 0u, 0u, instance);
          cleanup_failed |= val_ide_set_sel_stream(bdf, count, SEL_IDE_STREAM_ENABLE_MASK, 0u);
          cleanup_failed |= val_ide_set_sel_stream(rp_bdf, count, SEL_IDE_STREAM_ENABLE_MASK, 0u);
          cleanup_failed |= val_ide_set_sel_stream(bdf, count, SEL_IDE_XT_ENABLE_MASK, 0u);
          cleanup_failed |= val_ide_set_sel_stream(rp_bdf, count, SEL_IDE_XT_ENABLE_MASK, 0u);
      }

      /* Other exercisers may share the affected SMMU or Root Port. */
      if (cleanup_failed)
      {
          val_set_status(pe_index, "FAIL", 05);
          return;
      }
    }
  }

  if (test_fail)
      val_set_status(pe_index, "FAIL", 05);
  else if (test_skip || incomplete)
      val_set_status(pe_index, "SKIP", 01);
  else
      val_set_status(pe_index, "PASS", 01);

  return;

}


uint32_t
da_incoming_request_ide_sec_locked_entry(uint32_t num_pe)
{

  num_pe = 1;
  uint32_t status = ACS_STATUS_FAIL;  //default value

  status = val_initialize_test(TEST_NAME, TEST_DESC, num_pe, TEST_RULE);

  /* This check is when user is forcing us to skip this test */
  if (status != ACS_STATUS_SKIP)
      val_run_test_payload(num_pe, payload, 0);

  /* get the result from all PE and check for failure */
  status = val_check_for_error(num_pe);

  val_report_status(0, "END");

  return status;
}
