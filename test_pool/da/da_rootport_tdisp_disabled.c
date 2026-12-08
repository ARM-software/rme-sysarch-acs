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

#define TEST_NAME "da_rootport_tdisp_disabled"
#define TEST_DESC "RP rejects the request when RMEDA_CTL1.TDISP_EN==0     "
#define TEST_RULE "RRNQNM"

#define TEST_DATA_NUM_PAGES 1
#define TEST_DATA 0xAB


/*
 * 1. Disable TDISP and prepare the IDE stream and TDI.
 * 2. Check incoming DMA rejection; successful DMA is inconclusive without T/XT visibility.
 * 3. Read the downstream BAR through Root PAS and check for rejection.
 * 4. Stop the TDI and release the test resources.
 */
static
void
payload(void)
{

  uint32_t pe_index, pgt_attr_el3;
  uint32_t instance, num_exercisers;
  uint32_t e_bdf, rp_bdf, da_cap_base;
  uint32_t dma_len, test_data_blk_size;
  void *dram_buf_in_virt, *dram_buf_in_virt2;
  uint64_t Bar_Base;
  uint64_t rp_data, va;
  uint32_t test_fail = 0, test_skip = 1;
  uint32_t status, stream_id;
  const uint32_t count = 1;
  uint32_t dsf_bdf;
  uint32_t page_size = val_memory_page_size();
  uint32_t tbl_index;
  uint32_t dp_type;
  pcie_device_bdf_table *bdf_tbl_ptr;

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

  for (instance = 0; instance < num_exercisers; ++instance)
  {
      /* if init fail moves to next exerciser */
      if (val_exerciser_init(instance))
          continue;

      e_bdf = val_exerciser_get_bdf(instance);
      val_print(ACS_PRINT_TEST, " Exerciser BDF - 0x%x", e_bdf);

      /* Create a buffer of size TEST_DMA_SIZE in DRAM */
      dram_buf_in_virt = val_memory_alloc_pages(TEST_DATA_NUM_PAGES);
      if (dram_buf_in_virt == NULL)
      {
          val_print(ACS_PRINT_ERR, " DMA buffer allocation failed for BDF: 0x%x", e_bdf);
          test_fail++;
          continue;
      }

      /* Set the buffer to value 0 */
      val_memory_set(dram_buf_in_virt, test_data_blk_size, 0);
      dram_buf_in_virt2 = dram_buf_in_virt + dma_len;

      val_memory_set(dram_buf_in_virt, dma_len, TEST_DATA);

      /* Publish the source and remove dirty destination lines before DMA. */
      val_pe_cache_clean_invalidate_range((uint64_t)dram_buf_in_virt, test_data_blk_size);

      if (val_pcie_get_rootport(e_bdf, &rp_bdf))
      {
          val_memory_free_pages(dram_buf_in_virt, TEST_DATA_NUM_PAGES);
          continue;
      }

      /* Check for DA Capability */
      if (val_pcie_find_da_capability(rp_bdf, &da_cap_base) != PCIE_SUCCESS)
      {
          val_print(ACS_PRINT_WARN,
                        " PCIe DA DVSEC capability not present,bdf 0x%x", e_bdf);
          val_memory_free_pages(dram_buf_in_virt, TEST_DATA_NUM_PAGES);
          continue;
      }

      /* Disable TDISP before IDE setup to avoid a later Insecure transition. */
      if (val_pcie_disable_tdisp(rp_bdf))
      {
          val_print(ACS_PRINT_ERR, " Failed to disable TDISP for RP: 0x%x", rp_bdf);
          test_fail++;
          goto cleanup_unlock;
      }

      stream_id = val_generate_stream_id();
      status = val_pcie_ide_establish(e_bdf, rp_bdf, count, stream_id,
                                      PCIE_CREATE_BDF_PACKED(e_bdf));
      if (status == ACS_STATUS_SKIP)
          goto cleanup_unlock;
      if (status != ACS_STATUS_PASS)
      {
          val_print(ACS_PRINT_ERR, " Failed to establish PCIe IDE for BDF: 0x%x", e_bdf);
          test_fail++;
          goto cleanup_unlock;
      }

      if (val_device_lock(e_bdf, 0u))
      {
          val_print(ACS_PRINT_ERR, " Failed to lock the device: 0x%lx", e_bdf);
          test_fail++;
          goto cleanup_unlock;
      }
      test_skip = 0;

      if (val_exerciser_set_param(DMA_ATTRIBUTES, (uint64_t)dram_buf_in_virt, dma_len, instance)) {
          test_fail++;
          goto cleanup_unlock;
      }
      if (!val_exerciser_dma_status_valid(
              val_exerciser_ops(START_DMA, EDMA_TO_DEVICE, instance))) {
          test_fail++;
          goto cleanup_unlock;
      }

      if (val_exerciser_set_param(DMA_ATTRIBUTES, (uint64_t)dram_buf_in_virt2, dma_len, instance)) {
          test_fail++;
          goto cleanup_unlock;
      }
      if (!val_exerciser_dma_status_valid(
              val_exerciser_ops(START_DMA, EDMA_FROM_DEVICE, instance))) {
          test_fail++;
          goto cleanup_unlock;
      }

      /* Observe DMA writes through the CPU mapping used by the comparison. */
      __asm__ volatile ("dsb sy" ::: "memory");
      val_pe_cache_invalidate_range((uint64_t)dram_buf_in_virt2, dma_len);
      __asm__ volatile ("dsb sy" ::: "memory");

      if (!val_memory_compare(dram_buf_in_virt, dram_buf_in_virt2, dma_len))
      {
          val_print(ACS_PRINT_ERR,
                    " Incoming request is succesful when TDISP_EN=0 for instance %4x", instance);
          test_fail++;
          goto cleanup_unlock;
      }

cleanup_unlock:
      /* Also release IDE/session state when setup did not reach TDISP RUN. */
      if (val_device_unlock(e_bdf)) {
          val_print(ACS_PRINT_ERR, " Failed to unlock the device: 0x%lx", e_bdf);
          test_fail++;
      }

      val_memory_set(dram_buf_in_virt, dma_len * 2, 0);
      /* Return the buffer to the heap manager */
      val_memory_free_pages(dram_buf_in_virt, TEST_DATA_NUM_PAGES);
  }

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
              goto cleanup_unlock_rp;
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
                    " Outgoing request is successful when TDISP_EN=0 for instance %4x", instance);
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
      val_set_status(pe_index, "FAIL", 01);
  else if (test_skip)
      val_set_status(pe_index, "SKIP", 01);
  else
      val_set_status(pe_index, "PASS", 01);

  return;

}


uint32_t
da_rootport_tdisp_disabled_entry(uint32_t num_pe)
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
