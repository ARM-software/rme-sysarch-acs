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

#define TEST_NAME  "da_rootport_outgoing_tlp_ide_stream"
#define TEST_DESC  "Check RP IDE traffic and protected request rejection"
#define TEST_RULE  "RGKHSZ"

#define TEST_DATA_NUM_PAGES 1
#define TEST_DATA 0xAB


/*
 * 1. Enable TDISP, establish a Secure IDE stream, lock it and start the TDI.
 * 2. Perform Realm DMA and compare the source and destination buffers. Device
 *    reads exercise outgoing RP completions on the configured IDE stream.
 * 3. Clean up the DMA setup, then disable TDISP and prepare IDE and the TDI.
 * 4. Read the downstream BAR through Root PAS and expect rejection.
 * 5. Stop the TDI and release the device session.
 *
 */
static
void
payload(void)
{
  uint32_t ide_unsupported = 0;

  uint32_t pe_index;
  uint32_t instance, num_exercisers;
  uint32_t bdf, rp_bdf, da_cap_base;
  uint32_t dma_len, test_data_blk_size;
  uint32_t status;
  uint32_t count;
  void *dram_buf_in_virt, *dram_buf_in_virt2;
  uint64_t dram_buf_in_phys;
  uint64_t va1, va2, bar_base;
  uint32_t test_fail = 0, test_skip = 1;
  uint32_t sel_str_lock_bit;
  uint32_t stream_id;
  uint32_t pgt_attr_el3;
  uint64_t cfg_addr;
  uint32_t str_index;
  uint32_t device_id, its_id;
  uint32_t smmu_enabled, smmu_map_attempted;
  uint32_t stop_testing = 0;
  uint64_t saved_vttbr;
  uint32_t page_size = val_memory_page_size();
  uint32_t tbl_index, dp_type, dsf_bdf;
  uint64_t Bar_Base, rp_data, va;
  pcie_device_bdf_table *bdf_tbl_ptr;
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
      va1 = 0;
      va2 = 0;
      bar_base = 0;
      cfg_addr = 0;
      count = 0;
      dram_buf_in_virt = NULL;
      dram_buf_in_virt2 = NULL;
      dram_buf_in_phys = 0;
      smmu_enabled = 0;
      smmu_map_attempted = 0;
      val_memory_set(&pgt_desc, sizeof(pgt_desc), 0);

      /* if init fail moves to next exerciser */
      if (val_exerciser_init(instance))
          continue;

      bdf = val_exerciser_get_bdf(instance);

      if (val_pcie_get_rootport(bdf, &rp_bdf))
          continue;

      val_print(ACS_PRINT_TEST, " Exerciser BDF - 0x%x", bdf);

      /* Check for DA Capability */
      if (val_pcie_find_da_capability(rp_bdf, &da_cap_base) != PCIE_SUCCESS)
      {
          val_print(ACS_PRINT_ERR,
                        " PCIe DA DVSEC capability not present,bdf 0x%x", bdf);
          test_fail++;
          continue;
      }

      /* Now enable RMEDA_CTL1.TDISP_EN */
      if (val_pcie_enable_tdisp(rp_bdf))
      {
          val_print(ACS_PRINT_ERR, " Unable to set tdisp_en for BDF: 0x%x", rp_bdf);
          test_fail++;
          goto cleanup_tdisp;
      }

      count = 1;
      stream_id = val_generate_stream_id();

      /* S-SPDM and matching EP/RP keys must precede the Secure-state check. */
      status = val_pcie_ide_establish(bdf, rp_bdf, count, stream_id,
                                     PCIE_CREATE_BDF_PACKED(bdf));
      if (status == ACS_STATUS_SKIP)
      {
          ide_unsupported = 1;
          goto cleanup_tdisp;
      }
      if (status != ACS_STATUS_PASS)
      {
          val_print(ACS_PRINT_ERR, " Failed to establish PCIe IDE for bdf: 0x%x", bdf);
          test_fail++;
          goto cleanup_instance;
      }
      /* Lock the corresponding Selective IDE register block in RMEDA_CTL2 register */
      str_index = count - 1;
      sel_str_lock_bit = 1 << (str_index % 32);

      /* Map the configuration address before writing from root as ROOT PAS */
      va1 = val_get_free_va(val_get_min_tg());
      cfg_addr = val_pcie_get_bdf_config_addr(rp_bdf);
      pgt_attr_el3 = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE)
                          | GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW | PAS_ATTR(ROOT_PAS));
      if (val_add_mmu_entry_el3(va1, cfg_addr, pgt_attr_el3))
      {
          val_print(ACS_PRINT_ERR, " Failed to add MMU entry for cfg_addr: 0x%lx", cfg_addr);
          test_fail++;
          goto cleanup_instance;
      }

      /* Preserve the function's configuration offset within the mapped page. */
      va1 += cfg_addr & (val_get_min_tg() - 1u);

      shared_data->num_access = 1;
      shared_data->shared_data_access[0].addr = va1 + da_cap_base + RMEDA_CTL2;
      shared_data->shared_data_access[0].data = sel_str_lock_bit;
      shared_data->shared_data_access[0].access_type = WRITE_DATA;
      if (val_pe_access_mut_el3())
      {
          val_print(ACS_PRINT_ERR,
            " Failed to write RMEDA_CTL2 with sel_str_lock_bit: 0x%lx", sel_str_lock_bit);
          test_fail++;
          goto cleanup_instance;
      }
      /* Map the MMIO bar to REALM PAS */
      val_pcie_get_mmio_bar(bdf, &bar_base);
      if (bar_base == 0)
          goto cleanup_instance;

      va2 = val_get_free_va(val_get_min_tg());
      pgt_attr_el3 = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE)
                          | GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW | PAS_ATTR(REALM_PAS));
      if (val_add_mmu_entry_el3(va2, bar_base, pgt_attr_el3))
      {
        val_print(ACS_PRINT_ERR, " MMU mapping failed for bar_base: 0x%lx", bar_base);
        test_fail++;
        goto cleanup_instance;
      }

      if (val_device_lock(bdf, 0u))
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
      pgt_attr_el3 = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE)
                        | GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW | PAS_ATTR(REALM_PAS));

      if (val_add_mmu_entry_el3((uint64_t)dram_buf_in_virt,
                                (uint64_t)dram_buf_in_virt, pgt_attr_el3))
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
      mem_desc->attributes = PGT_STAGE2_AP_RW;

      /* Find SMMU node index for this exerciser instance */
      master.smmu_index = val_iovirt_get_rc_smmu_index(PCIE_EXTRACT_BDF_SEG(bdf),
                          PCIE_CREATE_BDF_PACKED(bdf));

      /* Enable SMMU globally so that the transaction passes
       * through the SMMU.
       */
      if (master.smmu_index != ACS_INVALID_INDEX) {
          if (val_smmu_enable(master.smmu_index)) {
                val_print(ACS_PRINT_ERR, " Exerciser %x smmu disable error", instance);
                val_set_status(pe_index, "FAIL", 04);
                test_fail++;
                goto cleanup_instance;
          }
          smmu_enabled = 1;
      }

      val_iovirt_get_device_info(PCIE_CREATE_BDF_PACKED(bdf),
                                     PCIE_EXTRACT_BDF_SEG(bdf),
                                     &device_id, &master.streamid,
                                     &its_id);
      /* Invalidate SMMU GPT cache entries after GPT updates for this stream. */
      if (val_smmu_gpt_invalidate_el3(&master))
      {
          val_print(ACS_PRINT_ERR, " Failed to invalidate SMMU GPT cache for stream 0x%lx",
                    master.streamid);
          test_fail++;
          goto cleanup_instance;
      }

      /* Get the VTTBR_EL2 and VTCR_EL2, populate them if they aren't already */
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
      /* Write pgt_base to the VTTBR register so that EL3 can update while programming STE */
      saved_vttbr = val_pe_reg_read(VTTBR);
      val_pe_reg_write(VTTBR, pgt_desc.pgt_base);

      /* Enable the stage2 mapping for Realm SMMU Transaction */
      master.stage2 = 1;
      val_print(ACS_PRINT_DEBUG, " Stream ID: 0x%lx", master.streamid);
      /* A failed map can still leave a partially configured Realm context. */
      smmu_map_attempted = 1;
      if (val_smmu_rlm_map_el3(&master, &pgt_desc))
      {
          val_print(ACS_PRINT_ERR, " Failed to map SMMU for instance %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }
      /* The device read requires the RP to send data completions to the Endpoint. */
      val_exerciser_set_param(DMA_ATTRIBUTES, (uint64_t)dram_buf_in_virt, dma_len, instance);
      if (val_exerciser_ops(START_DMA, EDMA_TO_DEVICE, instance))
      {
          val_print(ACS_PRINT_ERR, " DMA write failure to exerciser %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }

      val_exerciser_set_param(DMA_ATTRIBUTES, (uint64_t)dram_buf_in_virt2, dma_len, instance);
      if (val_exerciser_ops(START_DMA, EDMA_FROM_DEVICE, instance))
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

      test_skip = 0;

cleanup_instance:
      if (smmu_map_attempted)
      {
          val_pe_reg_write(VTTBR, saved_vttbr);
          if (val_smmu_rlm_unmap_el3(&master))
          {
              val_print(ACS_PRINT_ERR, " Realm unmap failed; retaining DMA resources", 0);
              test_fail++;
              stop_testing = 1;
              goto cleanup_ide;
          }
      }

      /* Release the Realm tables only after the stream no longer references them. */
      if (pgt_desc.pgt_base && val_rlm_pgt_destroy(&pgt_desc))
      {
          val_print(ACS_PRINT_ERR, " Realm table cleanup failed; retaining DMA buffer", 0);
          test_fail++;
          stop_testing = 1;
          goto cleanup_ide;
      }

      if (smmu_enabled)
          (void)val_smmu_disable(master.smmu_index);

      pgt_attr_el3 = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE)
                     | GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW | PAS_ATTR(NONSECURE_PAS));

      if (dram_buf_in_virt)
      {
          /* Clear the memory and its protection by making it NS. */
          if (val_add_mmu_entry_el3((uint64_t)dram_buf_in_virt, dram_buf_in_phys, pgt_attr_el3))
          {
            val_print(ACS_PRINT_ERR,
                " Free_mem: Failed to clear the memory protection for instance %4x", instance);
            test_fail++;
          }

          if (val_memory_set_el3((uint64_t *)dram_buf_in_virt, test_data_blk_size, 0))
          {
            val_print(ACS_PRINT_ERR,
                      " Free_mem: Failed to set memory to 0 for instance %4x", instance);
            test_fail++;
          }

          val_pe_cache_clean_invalidate_range((uint64_t)dram_buf_in_virt,
                                              (uint64_t)(test_data_blk_size));

          /* Return the buffer to the heap manager. */
          val_memory_free_pages(dram_buf_in_virt, TEST_DATA_NUM_PAGES);
      }

cleanup_ide:
      /* Shared cleanup stops TDISP and IDE keys, then closes SPDM. */
      if (val_device_unlock(bdf) != ACS_STATUS_PASS)
          test_fail++;
cleanup_tdisp:
      if (val_pcie_disable_tdisp(rp_bdf))
      {
          val_print(ACS_PRINT_ERR, " Failed to disable TDISP for BDF: 0x%x", rp_bdf);
          test_fail++;
      }
      if (stop_testing)
          break;
  }

  /* Require the successful-traffic phase before checking rejection. */
  if (test_fail || ide_unsupported || test_skip)
      goto test_done;

  test_skip = 1;
  count = 1;
  tbl_index = 0;
  bdf_tbl_ptr = val_pcie_bdf_table_ptr();
  if ((bdf_tbl_ptr == NULL) || (bdf_tbl_ptr->num_entries == 0))
  {
      val_print(ACS_PRINT_WARN, " No PCIe BDF entries discovered", 0);
      goto test_done;
  }

  while (tbl_index < bdf_tbl_ptr->num_entries)
  {
      rp_bdf = bdf_tbl_ptr->device[tbl_index++].bdf;
      dp_type = val_pcie_device_port_type(rp_bdf);

      if (dp_type == RP)
      {
          /* Check for DA Capability */
          if (val_pcie_find_da_capability(rp_bdf, &da_cap_base) != PCIE_SUCCESS)
          {
              val_print(ACS_PRINT_WARN,
                        " PCIe DA DVSEC capability not present,bdf 0x%x", rp_bdf);
              continue;
          }

          if (val_pcie_get_downstream_function(rp_bdf, &dsf_bdf))
              continue;

          /* Disable TDISP before establishing the default IDE stream. */
          if (val_pcie_disable_tdisp(rp_bdf))
          {
              val_print(ACS_PRINT_ERR, " Failed to disable TDISP for RP: 0x%x", rp_bdf);
              test_fail++;
              goto cleanup_unlock_rp;
          }
          stream_id = val_generate_stream_id();
          status = val_pcie_ide_establish(dsf_bdf, rp_bdf, count, stream_id,
                                          PCIE_CREATE_BDF_PACKED(dsf_bdf));
          if (status == ACS_STATUS_SKIP)
          {
              ide_unsupported = 1;
              goto cleanup_unlock_rp;
          }
          if (status != ACS_STATUS_PASS)
          {
              val_print(ACS_PRINT_ERR, " Failed to establish PCIe IDE for BDF: 0x%x", dsf_bdf);
              test_fail++;
              goto cleanup_unlock_rp;
          }

          if (val_device_lock(dsf_bdf, 0u))
          {
              val_print(ACS_PRINT_ERR,
                        " Failed to lock the device: 0x%lx", dsf_bdf);
              test_fail++;
              goto cleanup_unlock_rp;
          }

          /* Exercise downstream traffic, rather than RP-local registers. */
          val_pcie_get_mmio_bar(dsf_bdf, &Bar_Base);

          if (!Bar_Base)
              goto cleanup_unlock_rp;

          test_skip = 0;

          va = val_get_free_va(val_get_min_tg());
          pgt_attr_el3 = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE)
                          | GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW | PAS_ATTR(ROOT_PAS));
          if (val_add_gpt_entry_el3(Bar_Base, GPT_ANY) ||
              val_add_mmu_entry_el3(va, Bar_Base, pgt_attr_el3))
          {
              val_print(ACS_PRINT_ERR, " Failed to map downstream BAR: 0x%llx", Bar_Base);
              test_fail++;
              goto cleanup_unlock_rp;
          }
          /* Read the BAR itself, rather than the start of its mapped page. */
          va += Bar_Base & (val_get_min_tg() - 1u);

          shared_data->num_access = 1;
          shared_data->shared_data_access[0].addr = va;
          shared_data->shared_data_access[0].access_type = READ_DATA;
          if (val_pe_access_mut_el3())
          {
            val_print(ACS_PRINT_ERR, " MUT Access failed for VA: 0x%llx", va);
            test_fail++;
            goto cleanup_unlock_rp;
          }
          rp_data = shared_data->shared_data_access[0].data;
          if (rp_data != PCIE_UNKNOWN_RESPONSE)
          {
              val_print(ACS_PRINT_ERR,
                    " Outgoing request is successful when TDISP_EN=0 for BDF 0x%x", rp_bdf);
              test_fail++;
              goto cleanup_unlock_rp;
          }

cleanup_unlock_rp:
          if (val_device_unlock(dsf_bdf)) {
              val_print(ACS_PRINT_ERR, " Failed to unlock the device: 0x%lx", dsf_bdf);
              test_fail++;
          }
      }
  }

test_done:
  if (test_fail)
      val_set_status(pe_index, "FAIL", 05);
  else if (ide_unsupported || test_skip)
      val_set_status(pe_index, "SKIP", 01);
  else
      val_set_status(pe_index, "PASS", 01);

  return;

}


uint32_t
da_rootport_outgoing_tlp_ide_stream_entry(uint32_t num_pe)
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
