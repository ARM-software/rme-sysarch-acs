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

#define TEST_NAME  "da_rciep_requester_smmu_id_derivation"
#define TEST_DESC  "Check RCiEP requester Realm DMA using firmware StreamID"
#define TEST_RULE  "RZJJMZ"

#define TEST_DATA_NUM_PAGES 1
#define TEST_DATA 0xAB


/*
 * 1. Select an RCiEP exerciser and obtain its SMMU and StreamID from firmware.
 * 2. Start its TDI and configure Realm stage-2 translation for the DMA buffer.
 * 3. Perform DMA in both directions and compare the buffers through Realm PAS.
 * 4. Stop the TDI, remove the mapping and release resources.
 */
static
void
payload(void)
{
  uint32_t test_incomplete = 0;

  uint32_t pe_index;
  uint32_t instance, num_exercisers;
  uint32_t bdf;
  uint32_t dma_len, test_data_blk_size;
  uint32_t status;
  void *dram_buf_in_virt, *dram_buf_in_virt2;
  uint64_t dram_buf_in_phys;
  uint32_t test_fail = 0, test_skip = 1;
  uint32_t pgt_attr_el3;
  uint32_t device_id, its_id;
  uint32_t smmu_enabled, smmu_mapped;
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
      dram_buf_in_virt = NULL;
      dram_buf_in_virt2 = NULL;
      dram_buf_in_phys = 0;
      smmu_enabled = 0;
      smmu_mapped = 0;
      val_memory_set(&pgt_desc, sizeof(pgt_desc), 0);
      val_memory_set(&master, sizeof(master), 0);

      /* if init fail moves to next exerciser */
      if (val_exerciser_init(instance))
          continue;

      bdf = val_exerciser_get_bdf(instance);

      /* RZJJMZ applies to integrated endpoint requesters. */
      if (val_pcie_device_port_type(bdf) != RCiEP)
          continue;
      val_print(ACS_PRINT_TEST, " RCiEP exerciser BDF: 0x%x", bdf);

      master.smmu_index = val_iovirt_get_rc_smmu_index(PCIE_EXTRACT_BDF_SEG(bdf),
                                                      PCIE_CREATE_BDF_PACKED(bdf));
      if (master.smmu_index == ACS_INVALID_INDEX ||
          val_iovirt_get_device_info(PCIE_CREATE_BDF_PACKED(bdf), PCIE_EXTRACT_BDF_SEG(bdf),
                                     &device_id, &master.streamid, &its_id))
      {
          val_print(ACS_PRINT_WARN, " No SMMU requester mapping for RCiEP: 0x%x", bdf);
          test_incomplete = 1;
          continue;
      }

      /* An RCiEP uses its TDI session without an upstream RP IDE stream. */
      status = val_device_lock(bdf, 0u);
      if (status != ACS_STATUS_PASS)
      {
          if (status == ACS_STATUS_SKIP)
              test_incomplete = 1;
          else
          {
              val_print(ACS_PRINT_ERR, " Failed to start RCiEP TDI: 0x%x", bdf);
              test_fail++;
          }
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

      /* Enable translation for the RCiEP's firmware-derived StreamID. */
      if (val_smmu_enable(master.smmu_index))
      {
          val_print(ACS_PRINT_ERR, " Failed to enable SMMU for RCiEP: 0x%x", bdf);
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

      /* Get the translation control settings for the Realm stage-2 table. */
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
      smmu_mapped = 1; /* Include a partially installed context in cleanup. */
      if (val_smmu_rlm_map_el3(&master, &pgt_desc))
      {
          val_print(ACS_PRINT_ERR, " Failed to map SMMU for instance %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }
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
                    " RCiEP Realm DMA data mismatch for instance %4x", instance);
          test_fail++;
          goto cleanup_instance;
      }

      test_skip = 0;

cleanup_instance:
      /* Stop the RCiEP before releasing memory that it could still access. */
      if (val_device_unlock(bdf) != ACS_STATUS_PASS)
      {
          val_print(ACS_PRINT_ERR, " RCiEP stop failed; retaining DMA resources", 0);
          test_fail++;
          goto test_done;
      }
      if (smmu_mapped && val_smmu_rlm_unmap_el3(&master))
      {
          val_print(ACS_PRINT_ERR, " Realm unmap failed; retaining DMA resources", 0);
          test_fail++;
          goto test_done;
      }
      if (pgt_desc.pgt_base && val_rlm_pgt_destroy(&pgt_desc))
          test_fail++;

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


  }


test_done:
  if (test_fail)
      val_set_status(pe_index, "FAIL", 05);
  else if (test_incomplete || test_skip)
      val_set_status(pe_index, "SKIP", 01);
  else
      val_set_status(pe_index, "PASS", 01);

  return;

}


uint32_t
da_rciep_requester_smmu_id_derivation_entry(uint32_t num_pe)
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
