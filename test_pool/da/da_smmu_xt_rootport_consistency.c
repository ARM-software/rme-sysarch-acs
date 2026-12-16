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

#include "val/include/val.h"
#include "val/include/val_interface.h"

#include "val/include/val_da.h"
#include "val/include/val_el32.h"
#include "val/include/val_exerciser.h"
#include "val/include/val_iovirt.h"
#include "val/include/val_memory.h"
#include "val/include/val_pcie.h"
#include "val/include/val_pcie_enumeration.h"
#include "val/include/val_pe.h"
#include "val/include/val_pgt.h"
#include "val/include/val_smmu.h"

#define TEST_NAME "da_smmu_xt_rootport_consistency"
#define TEST_DESC "Check SMMU XT and Root Port XT consistency             "
#define TEST_RULE "RMJSFF"

#define TEST_DATA_NUM_PAGES 1u
#define TEST_SOURCE_PATTERN 0xABu
#define TEST_DEST_PATTERN   0xCDu
#define TEST_STREAM_INDEX   1u

static void
payload(void)
{
  pcie_device_bdf_table *bdf_table;
  smmu_master_attributes_t master;
  memory_region_descriptor_t mem_desc[2];
  pgt_descriptor_t pgt_desc_ns, pgt_desc_rlm;
  uint8_t *buffer, *source, *destination;
  uint64_t buffer_pa, source_pa, destination_pa, page_size, tee_readback, dma_control;
  uint32_t pe_index, status, result, rp_count = 0u, tested = 0u,
           incomplete = 0u, has_xt_smmu,
           index, rp_bdf, bdf, instance, num_exercisers;
  uint32_t xt_supported, stream_id, rp_da_cap, original_ctl1, original_ctl2;
  uint32_t device_id, its_id, r_idr3;
  uint32_t tee_control, dma_length, phase, transfer;
  uint32_t rp_state_saved, stream_configured, xt_attempted, smmu_enabled, ns_pgt_created,
           ns_map_attempted, rlm_smmu_mapped, gpt_updated;

  pe_index = val_pe_get_index_mpid(val_pe_get_mpid());

  /* Check if any SMMUs support TDISP-XT*/
  status = val_smmu_system_has_xt(&has_xt_smmu);
  if (status != ACS_STATUS_PASS)
  {
    val_print(ACS_PRINT_WARN, " Unable to query system SMMU XT support, status 0x%x", status);
    val_set_status(pe_index, status == ACS_STATUS_SKIP ? "SKIP" : "FAIL", 01);
    return;
  }

  /* SKIP the test if no XT capable SMMUs are found */
  if (has_xt_smmu == 0u)
  {
    val_print(ACS_PRINT_WARN, " No SMMU advertises XT support", 0);
    val_set_status(pe_index, "SKIP", 02);
    return;
  }

  bdf_table = val_pcie_bdf_table_ptr();
  if ((bdf_table == NULL) || (bdf_table->num_entries == 0u))
  {
    val_print(ACS_PRINT_WARN, " No PCIe devices discovered", 0);
    val_set_status(pe_index, "SKIP", 03);
    return;
  }

  if (bdf_table->num_entries > PCIE_DEVICE_BDF_TABLE_CAPACITY)
  {
    val_set_status(pe_index, "FAIL", 01);
    return;
  }

  /* Walk the BDF table and iterate over all RPs in the system*/
  for (index = 0u; index < bdf_table->num_entries; ++index)
  {
    rp_bdf = bdf_table->device[index].bdf;

    if (val_pcie_device_port_type(rp_bdf) != RP)
      continue;

    rp_count++;

    /* Check if RPs support XT*/
    status = val_ide_get_xt_support(rp_bdf, &xt_supported);
    if (status != ACS_STATUS_PASS)
    {
      val_set_status(pe_index, "FAIL", 01);
      return;
    }

    val_print(ACS_PRINT_TEST, " Root Port BDF: 0x%x", rp_bdf);
    val_print(ACS_PRINT_TEST, " XT Supported: %u", xt_supported);

    if (xt_supported != 0u)
    {
      tested++;
      continue;
    }

#if !ENABLE_SPDM
    val_print(ACS_PRINT_WARN, " RP 0x%x requires ENABLE_SPDM for IDE setup", rp_bdf);
    incomplete = 1u;
    continue;
#endif

    /* Direct-attached topology: use Function 0 of the downstream device. */
    if (val_pcie_get_downstream_function(rp_bdf, &bdf) ||
        val_pcie_function_header_type(bdf) != TYPE0_HEADER)
    {
      val_print(ACS_PRINT_WARN, " No downstream endpoint found below RP 0x%x", rp_bdf);
      incomplete = 1u;
      continue;
    }
    /* Normalize to Function 0, then find its exerciser instance for DMA control. */
    bdf &= ~0xffu;
    num_exercisers = val_exerciser_get_info(EXERCISER_NUM_CARDS);
    for (instance = 0u; instance < num_exercisers; ++instance)
      if (val_exerciser_get_bdf(instance) == bdf)
        break;
    if (instance == num_exercisers)
    {
      val_print(ACS_PRINT_WARN, " Function 0 BDF 0x%x is not a discovered exerciser", bdf);
      incomplete = 1u;
      continue;
    }
    if (val_exerciser_init(instance))
    {
      val_print(ACS_PRINT_WARN, " Exerciser initialization failed for BDF 0x%x", bdf);
      incomplete = 1u;
      continue;
    }

    /* Reset ownership for this RP before any setup can enter cleanup. */
    buffer            = NULL;
    buffer_pa         = 0u;
    rp_state_saved    = 0u;
    stream_configured = 0u;
    xt_attempted      = 0u;
    smmu_enabled      = 0u;
    ns_pgt_created    = 0u;
    ns_map_attempted  = 0u;
    rlm_smmu_mapped   = 0u;
    gpt_updated       = 0u;
    result            = ACS_STATUS_ERR;

    val_memory_set(&master, sizeof(master), 0);
    val_memory_set(mem_desc, sizeof(mem_desc), 0);
    val_memory_set(&pgt_desc_ns, sizeof(pgt_desc_ns), 0);
    val_memory_set(&pgt_desc_rlm, sizeof(pgt_desc_rlm), 0);
    master.smmu_index = ACS_INVALID_INDEX;

    /* Split one contiguous page into separate DMA source and destination buffers. */
    page_size = val_memory_page_size();
    if (page_size < 2u)
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }

    dma_length = (uint32_t)(page_size / 2u);

    /* Keep TDISP enabled so clearing XT is not a side effect of disabling TDISP. */
    if (val_pcie_find_da_capability(rp_bdf, &rp_da_cap) ||
        val_pcie_read_cfg(rp_bdf, rp_da_cap + RMEDA_CTL1, &original_ctl1) ||
        val_pcie_read_cfg(rp_bdf, rp_da_cap + RMEDA_CTL2, &original_ctl2))
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }
    /* Save RP controls before changing TDISP enablement and the stream lock. */
    rp_state_saved = 1u;
    if (val_ide_set_sel_stream_lock(rp_bdf, TEST_STREAM_INDEX, 0u) ||
        val_pcie_enable_tdisp(rp_bdf))
      goto cleanup;

    /* Enable XT before establishing the paired IDE stream. */
    if (val_ide_get_xt_support(bdf, &xt_supported) != ACS_STATUS_PASS)
      goto cleanup;
    if (xt_supported == 0u)
    {
      val_print(ACS_PRINT_WARN, " Exerciser BDF 0x%x cannot generate XT", bdf);
      result = ACS_STATUS_SKIP;
      goto cleanup;
    }
    xt_attempted = 1u;
    if (val_ide_set_sel_stream(bdf, TEST_STREAM_INDEX,
                               SEL_IDE_STREAM_ENABLE_MASK, 0u) ||
        val_ide_set_sel_stream(bdf, TEST_STREAM_INDEX,
                               SEL_IDE_XT_ENABLE_MASK, SEL_IDE_XT_ENABLE_MASK))
    {
      val_print(ACS_PRINT_WARN, " Cannot configure endpoint XT stream, BDF 0x%x", bdf);
      result = ACS_STATUS_SKIP;
      goto cleanup;
    }

    /* Use a common stream ID and requester ID for the paired EP/RP IDE setup. */
    stream_id = val_generate_stream_id();
    result = val_pcie_ide_establish(bdf, rp_bdf, TEST_STREAM_INDEX, stream_id,
                                    PCIE_CREATE_BDF_PACKED(bdf));
    if (result != ACS_STATUS_PASS)
    {
      /* Release partial setup before clearing the endpoint XT control. */
      goto cleanup;
    }
    stream_configured = 1u;

    /* Bind the XT-enabled stream through LOCK_INTERFACE and verify RUN before DMA. */
    if (val_ide_set_sel_stream_lock(rp_bdf, TEST_STREAM_INDEX, 1u))
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }
    result = val_device_lock(bdf, 1u);
    if (result != ACS_STATUS_PASS)
      goto cleanup;

    /* Allocate DMA storage only after the endpoint has entered RUN. */
    buffer = val_memory_alloc_pages(TEST_DATA_NUM_PAGES);
    if (buffer == NULL)
    {
      val_print(ACS_PRINT_WARN, " Unable to allocate DMA buffer for BDF 0x%x", bdf);
      result = ACS_STATUS_SKIP;
      goto cleanup;
    }

    buffer_pa = (uint64_t)val_memory_virt_to_phys(buffer);
    if (buffer_pa == 0u)
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }

    /* Both half-page buffers must fit in the allocation and its physical range. */
    if ((2ull * dma_length > TEST_DATA_NUM_PAGES * page_size) ||
        (buffer_pa > UINT64_MAX - (page_size - 1u)) ||
        ((uint64_t)val_memory_virt_to_phys(buffer + page_size - 1u) != buffer_pa + page_size - 1u))
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }

    source         = buffer;
    destination    = buffer + dma_length;
    source_pa      = buffer_pa;
    destination_pa = buffer_pa + dma_length;

    /* Confirm this endpoint routes through an XT-capable SMMU. */
    master.smmu_index =
        val_iovirt_get_rc_smmu_index(PCIE_EXTRACT_BDF_SEG(bdf), PCIE_CREATE_BDF_PACKED(bdf));
    if (master.smmu_index == ACS_INVALID_INDEX)
    {
      val_print(ACS_PRINT_WARN, " No SMMU mapping found for BDF 0x%x", bdf);
      result = ACS_STATUS_SKIP;
      goto cleanup;
    }

    result = val_smmu_read_r_idr3(master.smmu_index, &r_idr3);
    if (result != ACS_STATUS_PASS)
    {
      val_print(ACS_PRINT_WARN, " Unable to read SMMU_R_IDR3, index %u", master.smmu_index);
      goto cleanup;
    }
    if ((r_idr3 & SMMU_R_IDR3_XT_MASK) == 0u)
    {
      val_print(ACS_PRINT_WARN, " RP 0x%x exerciser is not behind an XT SMMU", rp_bdf);
      result = ACS_STATUS_SKIP;
      goto cleanup;
    }

    /* Resolve the requester to the StreamID used by both NS and Realm STEs. */
    if (val_iovirt_get_device_info(PCIE_CREATE_BDF_PACKED(bdf),
                                   PCIE_EXTRACT_BDF_SEG(bdf),
                                   &device_id,
                                   &master.streamid,
                                   &its_id))
    {
      val_print(ACS_PRINT_WARN, " No requester StreamID mapping for BDF 0x%x", bdf);
      result = ACS_STATUS_SKIP;
      goto cleanup;
    }

    val_print(ACS_PRINT_DEBUG, " Exerciser BDF: 0x%x", bdf);
    val_print(ACS_PRINT_DEBUG, " SMMU index: %u", master.smmu_index);
    val_print(ACS_PRINT_DEBUG, " StreamID: 0x%x", master.streamid);
    val_print(ACS_PRINT_DEBUG, " DMA source IOVA/PA: 0x%lx", source_pa);
    val_print(ACS_PRINT_DEBUG, " DMA destination IOVA/PA: 0x%lx", destination_pa);

    if (val_smmu_enable(master.smmu_index))
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }

    smmu_enabled = 1u;

    /* DMA must reach Non-secure memory after the RP clears XT. */
    if (val_add_gpt_entry_el3(buffer_pa, GPT_NONSECURE))
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }

    gpt_updated = 1u;

    /* Build an NS identity mapping so DMA addresses equal the allocated PAs. */
    mem_desc[0].virtual_address  = buffer_pa;
    mem_desc[0].physical_address = buffer_pa;
    mem_desc[0].length           = page_size;
    mem_desc[1].length           = 0u;

    pgt_desc_ns.ias = val_smmu_get_info(SMMU_IN_ADDR_SIZE, master.smmu_index);
    pgt_desc_ns.oas = val_smmu_get_info(SMMU_OUT_ADDR_SIZE, master.smmu_index);
    if ((pgt_desc_ns.ias == 0u) || (pgt_desc_ns.oas == 0u))
    {
      val_print(ACS_PRINT_WARN, " SMMU address sizes unavailable, index %u", master.smmu_index);
      result = ACS_STATUS_SKIP;
      goto cleanup;
    }

    if (val_pe_reg_read_tcr(0, &pgt_desc_ns.tcr))
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }

    pgt_desc_ns.mair       = val_pe_reg_read(MAIR_ELx);
    pgt_desc_ns.stage      = PGT_STAGE1;
    mem_desc[0].attributes = PGT_STAGE1_AP_RW;

    if (val_pgt_create(mem_desc, &pgt_desc_ns))
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }

    ns_pgt_created = 1u;

    /* Install the valid NS STE used by the baseline and XT-cleared requests. */
    master.stage2 = 0u;
    /* Mapping can fail after the STE is programmed. */
    ns_map_attempted = 1u;
    if (val_smmu_map(master, pgt_desc_ns))
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }

    /* Allocate the Realm STE using bypass, then invalidate it. A leaked XT=1
     * selects this invalid Realm STE and aborts.
     * The Non-secure STE remains valid for the baseline and XT-cleared DMA.
     */
    master.bypass = 1u;
    if (val_memory_map_el3_data((uint64_t)&master, sizeof(master), NONSECURE_PAS) ||
        val_memory_map_el3_data((uint64_t)&pgt_desc_rlm, sizeof(pgt_desc_rlm), NONSECURE_PAS))
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }
    if (val_smmu_rlm_map_el3(&master, &pgt_desc_rlm))
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }

    rlm_smmu_mapped = 1u;
    if (val_smmu_rlm_unmap_el3(&master))
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }

    rlm_smmu_mapped = 0u;
    master.bypass   = 0u;

    /* Synchronize cached GPT state before issuing either DMA stimulus. */
    if (val_smmu_gpt_invalidate_el3(&master))
    {
      result = ACS_STATUS_ERR;
      goto cleanup;
    }

    /* First prove the NS path, then check that the RP clears incoming XT.
     * A leaked XT=1 selects the invalid Realm STE instead of the valid NS STE.
     */
    for (phase = 0u; phase < 2u; ++phase)
    {
      /* Phase 0 requests {XT,T}={0,0}; phase 1 requests {1,0}. */
      tee_control = EXERCISER_TEE_PROGRAMMED | (phase ? EXERCISER_TEE_XT : 0u);
      val_print(ACS_PRINT_DEBUG, " DMA phase (0=baseline, 1=XT override): %u", phase);
      /* Distinct initial patterns prevent a rejected DMA from appearing to pass. */
      val_memory_set(source, dma_length, TEST_SOURCE_PATTERN);
      val_memory_set(destination, dma_length, TEST_DEST_PATTERN);
      val_pe_cache_clean_invalidate_range((uint64_t)source, dma_length);
      val_pe_cache_clean_invalidate_range((uint64_t)destination, dma_length);

      /* Read into exerciser scratch, then write it to the destination.
       * Reprogram attributes before each transfer: the exerciser may clear AT.
       */
      for (transfer = 0u; transfer < 2u; ++transfer)
      {
        if (val_exerciser_set_param(CFG_TXN_ATTRIBUTES, TXN_ADDR_TYPE,
                                     AT_UNTRANSLATED, instance) ||
            val_exerciser_set_param(EXERCISER_TEE_ATTRIBUTES, tee_control, 0u, instance) ||
            val_exerciser_get_param(EXERCISER_TEE_ATTRIBUTES, &tee_readback,
                                     &dma_control, instance))
        {
          result = ACS_STATUS_ERR;
          goto cleanup;
        }
        val_print(ACS_PRINT_DEBUG, " TEE_ATTR_CTL readback: 0x%lx", tee_readback);
        val_print(ACS_PRINT_DEBUG, " DMACTL1 readback: 0x%lx", dma_control);
        if ((tee_readback != tee_control) || (((dma_control >> 10) & 3u) != 1u))
        {
          val_print(ACS_PRINT_ERR, " DMA attribute readback mismatch", 0);
          result = ACS_STATUS_ERR;
          goto cleanup;
        }
        if (val_exerciser_set_param(DMA_ATTRIBUTES,
                                     transfer ? destination_pa : source_pa, dma_length, instance))
        {
          result = ACS_STATUS_ERR;
          goto cleanup;
        }
        status = val_exerciser_ops(START_DMA,
                                    transfer ? EDMA_FROM_DEVICE : EDMA_TO_DEVICE, instance);
        if (status != 0u)
        {
          val_print(ACS_PRINT_ERR, " DMA transfer failed, status: 0x%x", status);
          result = ACS_STATUS_FAIL;
          goto cleanup;
        }
      }

      /* Refresh the CPU view and verify every byte written by the device. */
      val_pe_cache_clean_invalidate_range((uint64_t)destination, dma_length);
      if (val_memory_compare(source, destination, dma_length))
      {
        val_print(ACS_PRINT_ERR, " DMA data mismatch in phase %u", phase);
        result = ACS_STATUS_FAIL;
        goto cleanup;
      }
      val_print(ACS_PRINT_DEBUG, " Full buffer comparison matched in phase %u", phase);
    }
    result = ACS_STATUS_PASS;

  cleanup:
    if (stream_configured != 0u)
    {
      /* Stop TDISP before releasing mappings or buffers; shared cleanup owns the keys. */
      if (val_ide_set_sel_stream_lock(rp_bdf, TEST_STREAM_INDEX, 0u))
        result = ACS_STATUS_ERR;
      if (val_device_unlock(bdf) != ACS_STATUS_PASS)
      {
        val_print(ACS_PRINT_ERR, " IDE key/session cleanup failed for EP 0x%x", bdf);
        result = ACS_STATUS_ERR;
      }
    }

    if (xt_attempted != 0u)
    {
      uint32_t restore_failed = 0u;
      restore_failed |= val_ide_set_sel_stream(bdf, TEST_STREAM_INDEX,
                                               SEL_IDE_STREAM_ENABLE_MASK, 0u);
      restore_failed |= val_ide_set_sel_stream(bdf, TEST_STREAM_INDEX,
                                               SEL_IDE_XT_ENABLE_MASK, 0u);
      if (restore_failed)
        result = ACS_STATUS_ERR;
    }

    (void)val_exerciser_set_param(EXERCISER_TEE_ATTRIBUTES, 0u, 0u, instance);

    /* Detach any remaining streams before releasing their translation tables. */
    status = ACS_STATUS_PASS;
    if ((rlm_smmu_mapped != 0u) && val_smmu_rlm_unmap_el3(&master))
      status = ACS_STATUS_ERR;
    if (ns_map_attempted != 0u)
    {
      master.stage2 = 0u;
      if (val_smmu_unmap(master))
        status = ACS_STATUS_ERR;
    }

    if ((smmu_enabled != 0u) && val_smmu_disable(master.smmu_index))
      status = ACS_STATUS_ERR;
    if (status != ACS_STATUS_PASS)
      result = ACS_STATUS_ERR;

    if ((ns_pgt_created != 0u) && (status == ACS_STATUS_PASS))
      val_pgt_destroy(pgt_desc_ns);

    /* Restore the allocation to the suite's GPT state before returning it. */
    if ((gpt_updated != 0u) && val_add_gpt_entry_el3(buffer_pa, GPT_ANY))
      result = ACS_STATUS_ERR;
    if ((buffer != NULL) && (status == ACS_STATUS_PASS))
      val_memory_free_pages(buffer, TEST_DATA_NUM_PAGES);

    /* Restore the original RP lock and TDISP enablement for subsequent tests. */
    if (rp_state_saved != 0u)
    {
      if (val_ide_set_sel_stream_lock(rp_bdf, TEST_STREAM_INDEX,
                                      (original_ctl2 >> (TEST_STREAM_INDEX - 1u)) & 1u))
        result = ACS_STATUS_ERR;
      if (((original_ctl1 & (1u << RMEDA_CTL1_TDISP_EN)) == 0u) &&
          val_pcie_disable_tdisp(rp_bdf))
        result = ACS_STATUS_ERR;
    }

    if (result != ACS_STATUS_PASS)
    {
      if (result == ACS_STATUS_SKIP)
        val_print(ACS_PRINT_WARN, " Required setup unavailable for BDF 0x%x", bdf);
      if (result != ACS_STATUS_SKIP)
      {
        val_set_status(pe_index, "FAIL", 02);
        return;
      }
      incomplete = 1u;
      continue;
    }
    tested++;
  }

  if ((rp_count == 0u) || (tested == 0u) || (incomplete != 0u))
  {
    val_print(ACS_PRINT_WARN, " RMJSFF Root Port coverage incomplete", 0);
    val_set_status(pe_index, "SKIP", 06);
  }
  else
    val_set_status(pe_index, "PASS", 01);
}

uint32_t
da_smmu_xt_rootport_consistency_entry(uint32_t num_pe)
{
  uint32_t status;

  num_pe = 1u;
  status = val_initialize_test(TEST_NAME, TEST_DESC, num_pe, TEST_RULE);
  if (status != ACS_STATUS_SKIP)
    val_run_test_payload(num_pe, payload, 0);

  status = val_check_for_error(num_pe);
  val_report_status(0, "END");
  return status;
}
