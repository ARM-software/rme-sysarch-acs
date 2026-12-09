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

#define STREAM_INDEX 1u
#define STREAM_LOCK  1u

static
void
payload(void)
{
  smmu_master_attributes_t master;
  memory_region_descriptor_t memory[2];
  pgt_descriptor_t ns, realm;
  uint32_t pe_index, instance, num_exercisers, ep_bdf, rp_bdf, da_cap_base;
  uint32_t test_fail = 0u, tested = 0u, incomplete = 0u;
  uint32_t status, locked, xt_case, device, its, before, after;
  uint32_t enabled, mapped, created, realm_mapped, gpt_changed, failed;
  uint32_t supported, control;
  uint64_t readback, dma_control;
  uint32_t attributes, transfer, dma_status, pgt_attr_el3;
  uint64_t pa, gpi, word, address, Bar_Base, va, rp_data;
  uint8_t *source, *destination;
  uint32_t page_size = val_memory_page_size();
  uint32_t dma_len = page_size / 2u;

  pe_index = val_pe_get_index_mpid(val_pe_get_mpid());

  num_exercisers = val_exerciser_get_info(EXERCISER_NUM_CARDS);

  for (instance = 0; instance < num_exercisers; ++instance)
  {
    /* Function 0 owns the IDE stream shared by the exerciser functions. */
    ep_bdf = val_exerciser_get_bdf(instance);
    if (PCIE_EXTRACT_BDF_FUNC(ep_bdf))
      continue;

    if (val_pcie_get_rootport(ep_bdf, &rp_bdf) ||
        val_pcie_find_da_capability(rp_bdf, &da_cap_base))
      continue;

    val_print(ACS_PRINT_TEST, " Root Port BDF - 0x%x", rp_bdf);
    if (val_exerciser_init(instance))
    {
      incomplete = 1u;
      continue;
    }

    /* Identify the SMMU and StreamID for this exerciser. */
    val_memory_set(&master, sizeof(master), 0);
    master.smmu_index = val_iovirt_get_rc_smmu_index(PCIE_EXTRACT_BDF_SEG(ep_bdf),
                                                     PCIE_CREATE_BDF_PACKED(ep_bdf));
    if (master.smmu_index == ACS_INVALID_INDEX || page_size != val_get_min_tg())
    {
      incomplete = 1u;
      continue;
    }

    enabled = mapped = created = realm_mapped = gpt_changed = 0u;
    source = NULL;
    status = ACS_STATUS_ERR;

    val_memory_set(&ns, sizeof(ns), 0);
    val_memory_set(&realm, sizeof(realm), 0);
    val_memory_set(memory, sizeof(memory), 0);

    if (val_iovirt_get_device_info(PCIE_CREATE_BDF_PACKED(ep_bdf), PCIE_EXTRACT_BDF_SEG(ep_bdf),
                                   &device, &master.streamid, &its))
      goto cleanup_dma;

    /* Split one page into the DMA source and destination buffers. */
    source = val_memory_alloc_pages(TEST_DATA_NUM_PAGES);
    if (!source)
      goto cleanup_dma;

    destination = source + dma_len;
    pa = (uint64_t)val_memory_virt_to_phys(source);
    if (!pa || pa > UINT64_MAX - page_size ||
        (uint64_t)val_memory_virt_to_phys(source + page_size - 1u) != pa + page_size - 1u)
      goto cleanup_dma;

    /* Save the original GPI and allow Non-secure DMA. */
    val_pe_cache_clean_invalidate_range((uint64_t)source, page_size);
    if (val_get_gpt_entry_el3(pa, &gpi) || val_add_gpt_entry_el3(pa, GPT_NONSECURE))
      goto cleanup_dma;
    gpt_changed = 1u;

    if (val_smmu_enable(master.smmu_index))
      goto cleanup_dma;
    enabled = 1u;

    /* Map the buffer for requests forwarded with T and XT cleared. */
    memory[0].virtual_address = memory[0].physical_address = pa;
    memory[0].length = page_size;
    memory[0].attributes = PGT_STAGE1_AP_RW;
    ns.ias = val_smmu_get_info(SMMU_IN_ADDR_SIZE, master.smmu_index);
    ns.oas = val_smmu_get_info(SMMU_OUT_ADDR_SIZE, master.smmu_index);
    ns.stage = PGT_STAGE1;
    ns.mair = val_pe_reg_read(MAIR_ELx);

    if (val_pe_reg_read_tcr(0, &ns.tcr) || val_pgt_create(memory, &ns))
      goto cleanup_dma;
    created = 1u;

    /* Unmap during cleanup even if setup fails partway through. */
    mapped = 1u;
    if (val_smmu_map(master, ns))
      goto cleanup_dma;

    /* Leave the Realm STE invalid so a leaked T or XT produces a fault. */
    master.bypass = 1u;
    if (val_memory_map_el3_data((uint64_t)&master, sizeof(master), NONSECURE_PAS) ||
        val_memory_map_el3_data((uint64_t)&realm, sizeof(realm), NONSECURE_PAS) ||
        val_smmu_rlm_map_el3(&master, &realm))
      goto cleanup_dma;
    realm_mapped = 1u;

    if (val_smmu_rlm_unmap_el3(&master))
      goto cleanup_dma;
    realm_mapped = 0u;
    master.bypass = 0u;

    if (val_smmu_gpt_invalidate_el3(&master))
      goto cleanup_dma;

    /* Run the legacy case first, then the XT case if the RP supports it. */
    for (xt_case = 0u; xt_case <= 1u; ++xt_case)
    {
      if (xt_case)
      {
        if (val_ide_get_xt_support(rp_bdf, &supported))
        {
          status = ACS_STATUS_ERR;
          break;
        }
        if (!supported)
          break;

        if (val_ide_get_xt_support(ep_bdf, &supported))
        {
          status = ACS_STATUS_ERR;
          break;
        }
        if (!supported)
        {
          val_print(ACS_PRINT_WARN, " No usable XT endpoint for RP 0x%x", rp_bdf);
          status = ACS_STATUS_SKIP;
          break;
        }
      }

      locked = 0u;
      status = ACS_STATUS_ERR;

      if (val_pcie_read_cfg(rp_bdf, da_cap_base + RMEDA_CTL2, &control))
        break;
      if (control & STREAM_LOCK)
      {
        status = ACS_STATUS_SKIP;
        break;
      }

      /* Disable TDISP before establishing the IDE stream. */
      if (val_pcie_disable_tdisp(rp_bdf))
        break;

      if (xt_case &&
          (val_ide_set_sel_stream(ep_bdf, STREAM_INDEX, SEL_IDE_STREAM_ENABLE_MASK, 0u) ||
           val_ide_set_sel_stream(rp_bdf, STREAM_INDEX, SEL_IDE_STREAM_ENABLE_MASK, 0u) ||
           val_ide_set_sel_stream(ep_bdf, STREAM_INDEX, SEL_IDE_XT_ENABLE_MASK,
                                  SEL_IDE_XT_ENABLE_MASK) ||
           val_ide_set_sel_stream(rp_bdf, STREAM_INDEX, SEL_IDE_XT_ENABLE_MASK,
                                  SEL_IDE_XT_ENABLE_MASK)))
        goto cleanup_stream;

      status = val_pcie_ide_establish(ep_bdf, rp_bdf, STREAM_INDEX, val_generate_stream_id(),
                                      PCIE_CREATE_BDF_PACKED(ep_bdf));
      if (status != ACS_STATUS_PASS)
        goto cleanup_stream;

      /* Lock the stream so an unlocked stream cannot explain a rejection. */
      status = ACS_STATUS_ERR;
      if (val_ide_set_sel_stream_lock(rp_bdf, STREAM_INDEX, 1u))
        goto cleanup_stream;
      locked = 1u;

      /* Enter TDI RUN for both request checks. */
      if (val_device_lock(ep_bdf, xt_case))
        goto cleanup_stream;

      /* Incoming request with T or XT set. */
      val_print(ACS_PRINT_TEST, " Incoming TDISP disabled, XT case %u", xt_case);
      val_memory_set(source, dma_len, TEST_DATA);
      val_memory_set(destination, dma_len, 0x55u);
      val_pe_cache_clean_invalidate_range((uint64_t)source, page_size);

      /* Start with an empty Realm event queue to identify new faults. */
      if (val_smmu_last_rlm_event_el3(master.smmu_index, &before, &word, &address))
        goto cleanup_stream;
      if (word)
      {
        val_print(ACS_PRINT_WARN, " Realm event queue is not empty", 0);
        status = ACS_STATUS_SKIP;
        goto cleanup_stream;
      }

      attributes = EXERCISER_TEE_PROGRAMMED |
                   (xt_case ? EXERCISER_TEE_XT : EXERCISER_TEE_T);

      /* Read the source into exerciser scratch, then write it to the destination.
       * Reprogram the same T/XT and untranslated address type for each transfer.
       */
      for (transfer = 0u; transfer < 2u; ++transfer)
      {
        uint32_t direction = transfer == 0u ? EDMA_TO_DEVICE : EDMA_FROM_DEVICE;

        if (val_exerciser_set_param(CFG_TXN_ATTRIBUTES, TXN_ADDR_TYPE, AT_UNTRANSLATED,
                                    instance) ||
            val_exerciser_set_param(EXERCISER_TEE_ATTRIBUTES, attributes, 0u, instance) ||
            val_exerciser_get_param(EXERCISER_TEE_ATTRIBUTES, &readback, &dma_control,
                                    instance) ||
            readback != attributes || ((dma_control >> 10) & 3u) != 1u ||
            val_exerciser_set_param(DMA_ATTRIBUTES, pa + transfer * dma_len, dma_len,
                                    instance))
          goto cleanup_stream;

        dma_status = val_exerciser_ops(START_DMA, direction, instance);
        if (!val_exerciser_dma_status_valid(dma_status))
          goto cleanup_stream;
      }

      val_pe_cache_clean_invalidate_range((uint64_t)destination, dma_len);
      if (!val_memory_compare(source, destination, dma_len))
      {
        val_print(ACS_PRINT_TEST, " DMA data match, presumed T/XT cleared", 0);
      }
      else
      {
        /* Distinguish RP rejection from a fault at the invalid Realm STE. */
        if (val_smmu_last_rlm_event_el3(master.smmu_index, &after, &word, &address))
          goto cleanup_stream;

        if (after != before)
        {
          if ((word >> 32) != master.streamid)
          {
            status = ACS_STATUS_SKIP;
            goto cleanup_stream;
          }

          val_print(ACS_PRINT_ERR, " Unexpected Realm event for SID %x", master.streamid);
          if (val_smmu_ack_rlm_event_el3(master.smmu_index, after))
            val_print(ACS_PRINT_ERR, " Realm event ACK failed", 0);

          status = ACS_STATUS_FAIL;
          goto cleanup_stream;
        }

        val_print(ACS_PRINT_TEST, " DMA data mismatch, presumed RP rejection", 0);
      }

      /* Outgoing Root PAS read on the same locked stream. */
      val_pcie_get_mmio_bar(ep_bdf, &Bar_Base);

      if (!Bar_Base)
      {
        status = ACS_STATUS_SKIP;
        goto cleanup_stream;
      }

      va = val_get_free_va(val_get_min_tg());
      pgt_attr_el3 =
          LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE) |
                      GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW | PAS_ATTR(ROOT_PAS));
      if (val_add_gpt_entry_el3(Bar_Base, GPT_ANY) ||
          val_add_mmu_entry_el3(va, Bar_Base, pgt_attr_el3))
      {
        val_print(ACS_PRINT_ERR, " Failed to map downstream BAR: 0x%llx", Bar_Base);
        goto cleanup_stream;
      }

      val_print(ACS_PRINT_TEST, " Outgoing Root PAS, XT case %u", xt_case);
      shared_data->num_access = 1;
      shared_data->shared_data_access[0].addr = va;
      shared_data->shared_data_access[0].access_type = READ_DATA;
      if (val_pe_access_mut_el3())
      {
        val_print(ACS_PRINT_ERR, " MUT Access failed for VA: 0x%llx", va);
        goto cleanup_stream;
      }

      rp_data = shared_data->shared_data_access[0].data;
      if (rp_data != PCIE_UNKNOWN_RESPONSE)
      {
        val_print(ACS_PRINT_ERR, " Outgoing request is successful when TDISP_EN=0 for RP %x",
                  rp_bdf);
        goto cleanup_stream;
      }

      status = ACS_STATUS_PASS;

    cleanup_stream:
      /* Release the stream and clear the exerciser override before the next case. */
      failed = 0u;
      if (locked)
        failed |= val_ide_set_sel_stream_lock(rp_bdf, STREAM_INDEX, 0u);
      failed |= val_device_unlock(ep_bdf);

      if (xt_case)
      {
        failed |= val_ide_set_sel_stream(ep_bdf, STREAM_INDEX, SEL_IDE_STREAM_ENABLE_MASK, 0u);
        failed |= val_ide_set_sel_stream(rp_bdf, STREAM_INDEX, SEL_IDE_STREAM_ENABLE_MASK, 0u);
        failed |= val_ide_set_sel_stream(ep_bdf, STREAM_INDEX, SEL_IDE_XT_ENABLE_MASK, 0u);
        failed |= val_ide_set_sel_stream(rp_bdf, STREAM_INDEX, SEL_IDE_XT_ENABLE_MASK, 0u);
      }
      failed |= val_exerciser_set_param(EXERCISER_TEE_ATTRIBUTES, 0u, 0u, instance);

      if (failed)
        status = ACS_STATUS_ERR;
      if (status != ACS_STATUS_PASS)
        break;
    }

  cleanup_dma:
    /* Remove mappings and restore the original GPI before freeing memory. */
    failed = 0u;
    if (realm_mapped)
      failed |= val_smmu_rlm_unmap_el3(&master);
    if (mapped)
      failed |= val_smmu_unmap(master);

    if (gpt_changed)
      failed |= val_add_gpt_entry_el3(pa, gpi);
    if (enabled)
    {
      if (gpt_changed)
        failed |= val_smmu_gpt_invalidate_el3(&master);
      failed |= val_smmu_disable(master.smmu_index);
    }

    if (created && !failed)
      val_pgt_destroy(ns);
    if (source && !failed)
      val_memory_free_pages(source, TEST_DATA_NUM_PAGES);

    if (failed || (status != ACS_STATUS_PASS && status != ACS_STATUS_SKIP))
      test_fail++;
    else if (status == ACS_STATUS_SKIP)
      incomplete = 1u;
    else
      tested++;
  }

  if (test_fail)
    val_set_status(pe_index, "FAIL", 01);
  else if (!tested || incomplete)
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
