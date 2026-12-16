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
#include "val/include/val_da.h"
#include "val/include/val_exerciser.h"
#include "val/include/val_pcie.h"
#include "val/include/val_pe.h"
#include "val/include/val_el32.h"
#include "val/include/val_iovirt.h"
#include "val/include/val_memory.h"
#include "val/include/val_pcie_enumeration.h"
#include "val/include/val_pgt.h"
#include "val/include/val_smmu.h"

#define TEST_NAME "da_rjxrng_request_attributes"
#define TEST_DESC "Check request and ATC invalidate T/XT attributes"
#define TEST_RULE "RJXRNG"

#define DMA_BYTES 64u
#define STREAM_INDEX 1u
#define STREAM_LOCK  1u
#define SMMU_NSCFG_CHECK_INCOMING 1u
#define REALM_EVENT_PERMISSION 0x13u

/* Run three phases in order:
 * Outgoing: check PE NS/Realm request T/XT with RP XT disabled and enabled.
 * Incoming: check untranslated DMA context/PAS selection and RP XT clearing.
 * ATC invalidate: check the received Realm invalidate message has T=1, XT=0.
 */
#define OUTGOING_REQUESTS 0u
#define INCOMING_REQUESTS 1u
#define ATC_INVALIDATE 2u
#define NUM_SUBCHECKS 3u

static void payload(void)
{
  smmu_master_attributes_t ns_master, realm_master;
  pgt_descriptor_t ns_pgt, realm_pgt;
  memory_region_descriptor_t memory[2];
  void *allocation;
  uint64_t access_address, original_gpi, va, granule;
  uint64_t pa, page_size, response, ats_status;
  uint64_t tee_readback, dma_control, dma_address, word, address;
  uint32_t pe_index, count, instance, phase, status, cleanup_failed;
  uint32_t tested, skipped, unknown, supported, gpt_saved, applicable;
  uint32_t incomplete = 0u;
  uint32_t xt, realm, access_value, value, expected, idr, device, its;
  uint32_t ats_cap, ats_saved, ats_control, ats_changed;
  uint32_t ns_created, realm_created, ns_mapped, realm_mapped, enabled;
  uint32_t gpt_changed, index, case_status;
  uint32_t before, after, transfer, attributes, direction, dma_status, offset;
  uint32_t bdf, rp_bdf, xt_mode, ep_xt_supported, da_cap, stream_id, state;
  uint32_t saved_ctl1, saved_ctl2, configured, tdi_running, monitor_started;
  uint32_t ports[2], control_offset[2], saved[2][3], port, cap;
  uint64_t mmio_attrs;
  uint32_t access_pas;
  VAL_EXERCISER_TRANSACTION_RECORD record;

  static const struct
  {
    uint32_t tee;
    uint32_t realm;
    uint32_t ns_context;
    uint32_t reject;
    uint32_t disable_rp_xt;
    uint32_t pattern;
    const char *name;
  } stimuli[] = {
      {
          .tee = 0u,
          .realm = 0u,
          .ns_context = 1u,
          .reject = 0u,
          .pattern = 0x21u,
          .name = "{XT,T}={0,0}: NS context / NS PAS",
      },
      {
          .tee = EXERCISER_TEE_XT | EXERCISER_TEE_T,
          .realm = 1u,
          .ns_context = 0u,
          .reject = 0u,
          .pattern = 0x32u,
          .name = "{XT,T}={1,1}: Realm context / Realm PAS",
      },
      {
          .tee = EXERCISER_TEE_XT,
          .realm = 1u,
          .ns_context = 0u,
          .reject = 1u,
          .pattern = 0x43u,
          .name = "{XT,T}={1,0}: Realm output PAS mismatch rejected",
      },
      {
          .tee = EXERCISER_TEE_XT | EXERCISER_TEE_T,
          .realm = 1u,
          .ns_context = 0u,
          .reject = 0u,
          .pattern = 0x54u,
          .name = "{XT,T}={1,1}: recovery control",
      },
      {
          .tee = EXERCISER_TEE_T,
          .realm = 1u,
          .ns_context = 0u,
          .pattern = 0x87u,
          .name = "{XT,T}={0,1}: Unknown PAS / Realm output",
      },
      {
          .tee = EXERCISER_TEE_T,
          .realm = 0u,
          .ns_context = 0u,
          .pattern = 0x98u,
          .name = "{XT,T}={0,1}: Unknown PAS / NS output",
      },
      {
          .tee = EXERCISER_TEE_XT,
          .realm = 0u,
          .ns_context = 0u,
          .reject = 0u,
          .pattern = 0x65u,
          .name = "{XT,T}={1,0}: Realm context / NS PAS",
      },
      {
          .tee = EXERCISER_TEE_XT,
          .realm = 0u,
          .ns_context = 1u,
          .reject = 0u,
          .pattern = 0x76u,
          .disable_rp_xt = 1u,
          .name = "XT disabled: {1,0} becomes {0,0}",
      },
  };

  pe_index = val_pe_get_index_mpid(val_pe_get_mpid());
  count = val_exerciser_get_info(EXERCISER_NUM_CARDS);
  granule = val_get_min_tg();
  mmio_attrs = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE) |
                           GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW);

#if !ENABLE_SPDM
  val_print(ACS_PRINT_WARN, " RJXRNG requires ENABLE_SPDM to verify TDI RUN", 0);
  val_set_status(pe_index, "SKIP", 02);
  return;
#endif

  /* Run independent phases in order; failures take precedence over missing coverage. */
  for (phase = OUTGOING_REQUESTS; phase < NUM_SUBCHECKS; ++phase)
  {
    if (phase == OUTGOING_REQUESTS)
      val_print(ACS_PRINT_TEST, " RJXRNG: outgoing memory requests", 0);
    else if (phase == INCOMING_REQUESTS)
      val_print(ACS_PRINT_TEST, " RJXRNG: incoming untranslated DMA", 0);
    else
      val_print(ACS_PRINT_TEST, " RJXRNG: ATC invalidate message", 0);

    tested = skipped = unknown = 0u;

    /* instance is the index of an exerciser card in the discovered exerciser list. */
    for (instance = 0u; instance < count; ++instance)
    {
      /* Reset ownership before any setup can enter the common cleanup. */
      allocation = NULL;
      ns_created = realm_created = ns_mapped = realm_mapped = 0u;
      enabled = gpt_changed = ats_changed = gpt_saved = 0u;
      configured = tdi_running = applicable = monitor_started = 0u;
      status = ACS_STATUS_ERR;
      bdf = rp_bdf = 0u;

      val_memory_set(&ns_master, sizeof(ns_master), 0);
      val_memory_set(&realm_master, sizeof(realm_master), 0);
      val_memory_set(&ns_pgt, sizeof(ns_pgt), 0);
      val_memory_set(&realm_pgt, sizeof(realm_pgt), 0);

      /* Exercise Function 0 once for each directly associated Root Port. */
      if (val_exerciser_init(instance))
      {
        val_print(ACS_PRINT_WARN, " Exerciser initialization unavailable: %u", instance);
        unknown++;
        status = ACS_STATUS_SKIP;
        goto cleanup;
      }

      bdf = val_exerciser_get_bdf(instance);
      if (PCIE_EXTRACT_BDF_FUNC(bdf) != 0u)
        continue;

      if (val_pcie_get_rootport(bdf, &rp_bdf))
      {
        /* An exerciser without an associated RP is outside this RP test. */
        val_print(ACS_PRINT_DEBUG, " No Root Port found for BDF 0x%x", bdf);
        continue;
      }

      if (val_ide_get_xt_support(rp_bdf, &supported))
        goto cleanup;

      if (!supported)
      {
        val_print(ACS_PRINT_TEST, " XT checks not applicable to RP 0x%x", rp_bdf);
        continue;
      }

      applicable = 1u;
      xt_mode = phase != OUTGOING_REQUESTS;
      if (val_ide_get_xt_support(bdf, &ep_xt_supported))
        goto cleanup;

      if (xt_mode && !ep_xt_supported)
      {
        val_print(ACS_PRINT_WARN, " Endpoint does not support XT: 0x%x", bdf);
        status = ACS_STATUS_SKIP;
        goto cleanup;
      }

      if (val_pcie_find_da_capability(rp_bdf, &da_cap))
      {
        val_print(ACS_PRINT_WARN, " RME-DA capability unavailable on RP 0x%x", rp_bdf);
        status = ACS_STATUS_SKIP;
        goto cleanup;
      }

      if (val_pcie_read_cfg(rp_bdf, da_cap + RMEDA_CTL1, &saved_ctl1) ||
          val_pcie_read_cfg(rp_bdf, da_cap + RMEDA_CTL2, &saved_ctl2))
        goto cleanup;

      if (saved_ctl2 & STREAM_LOCK)
      {
        val_print(ACS_PRINT_WARN, " RP stream is already locked: 0x%x", rp_bdf);
        status = ACS_STATUS_SKIP;
        goto cleanup;
      }

      /* Save EP/RP stream controls and RID associations before changing either port. */
      ports[0] = bdf;
      ports[1] = rp_bdf;
      for (port = 0u; port < 2u; ++port)
      {
        if (val_pcie_find_capability(ports[port], PCIE_ECAP, ECID_IDE, &cap) ||
            val_pcie_read_cfg(ports[port], cap + IDE_CAP_REG, &value))
          goto cleanup;

        control_offset[port] = cap + IDE_CAP_REG_SIZE + SEL_IDE_CAP_CNTRL_REG;
        if (value & LINK_IDE_STR_MASK)
          control_offset[port] += (((value & NUM_TC_SUPP_MASK) >> NUM_TC_SUPP_SHIFT) + 1u) *
                                  LINK_IDE_BLK_SIZE;

        if (val_pcie_read_cfg(ports[port], control_offset[port], &saved[port][0]) ||
            val_pcie_read_cfg(ports[port], control_offset[port] + 8u, &saved[port][1]) ||
            val_pcie_read_cfg(ports[port], control_offset[port] + 12u, &saved[port][2]))
          goto cleanup;
      }

      /* Never replace the keys and associations of an active IDE stream. */
      if ((saved[0][0] & SEL_IDE_STREAM_ENABLE_MASK) ||
          (saved[1][0] & SEL_IDE_STREAM_ENABLE_MASK))
      {
        val_print(ACS_PRINT_WARN, " Selective IDE stream is already enabled", 0);
        status = ACS_STATUS_SKIP;
        goto cleanup;
      }

      configured = 1u;
      stream_id = val_generate_stream_id();

      /* Configure XT with the streams disabled; IDE establishment enables them. */
      if (val_pcie_enable_tdisp(rp_bdf) ||
          val_pcie_read_cfg(rp_bdf, da_cap + RMEDA_CTL1, &value) ||
          !(value & (1u << RMEDA_CTL1_TDISP_EN)) ||
          val_ide_set_sel_stream(bdf, STREAM_INDEX, SEL_IDE_STREAM_ENABLE_MASK, 0u) ||
          val_ide_set_sel_stream(rp_bdf, STREAM_INDEX, SEL_IDE_STREAM_ENABLE_MASK, 0u))
        goto cleanup;

      if ((ep_xt_supported &&
           val_ide_set_sel_stream(bdf, STREAM_INDEX, SEL_IDE_XT_ENABLE_MASK,
                                 xt_mode ? SEL_IDE_XT_ENABLE_MASK : 0u)) ||
          val_ide_set_sel_stream(rp_bdf, STREAM_INDEX, SEL_IDE_XT_ENABLE_MASK,
                                xt_mode ? SEL_IDE_XT_ENABLE_MASK : 0u))
        goto cleanup;

      status = val_pcie_ide_establish(bdf, rp_bdf, STREAM_INDEX, stream_id,
                                      PCIE_CREATE_BDF_PACKED(bdf));
      if (status != ACS_STATUS_PASS)
        goto cleanup;
      status = ACS_STATUS_ERR;
      if (val_get_sel_str_status(rp_bdf, STREAM_INDEX, &state) || state != STREAM_STATE_SECURE)
        goto cleanup;

      /* Lock the RP stream, then bind the TDI and verify RUN. */
      if (val_ide_set_sel_stream_lock(rp_bdf, STREAM_INDEX, 1u) ||
          val_pcie_read_cfg(rp_bdf, da_cap + RMEDA_CTL2, &value) || !(value & STREAM_LOCK) ||
          val_device_lock(bdf, xt_mode))
        goto cleanup;

      tdi_running = 1u;
      val_print(ACS_PRINT_TEST, " Root Port: 0x%x", rp_bdf);

      if (phase == OUTGOING_REQUESTS)
      {
        status = ACS_STATUS_ERR;
        if (val_exerciser_get_param(EXERCISER_TEE_STIMULUS, &access_address, &response, instance) ||
            access_address == 0u)
        {
          status = ACS_STATUS_SKIP;
          goto cleanup;
        }

        /* Permit both PAS values to reach the BAR instead of testing GPT filtering. */
        if (val_get_gpt_entry_el3(access_address, &original_gpi))
        {
          status = ACS_STATUS_ERR;
          goto cleanup;
        }

        gpt_saved = 1u;
        if (val_add_gpt_entry_el3(access_address, GPT_ANY))
          goto cleanup;

        va = val_get_free_va(granule);
        for (xt = 0u; xt <= 1u; ++xt)
        {
          if (xt != 0u)
          {
            /* Stop and unlock before changing XT; reestablish IDE before RUN. */
            if (val_ide_set_sel_stream_lock(rp_bdf, STREAM_INDEX, 0u) ||
                val_device_unlock(bdf))
              goto cleanup;

            tdi_running = 0u;
            if (val_ide_set_sel_stream(rp_bdf, STREAM_INDEX, SEL_IDE_STREAM_ENABLE_MASK, 0u) ||
                val_ide_set_sel_stream(rp_bdf, STREAM_INDEX, SEL_IDE_XT_ENABLE_MASK,
                                       SEL_IDE_XT_ENABLE_MASK) ||
                val_pcie_ide_establish(bdf, rp_bdf, STREAM_INDEX, stream_id,
                                      PCIE_CREATE_BDF_PACKED(bdf)) ||
                val_get_sel_str_status(rp_bdf, STREAM_INDEX, &state) ||
                state != STREAM_STATE_SECURE ||
                val_ide_set_sel_stream_lock(rp_bdf, STREAM_INDEX, 1u) ||
                val_device_lock(bdf, xt_mode))
              goto cleanup;

            tdi_running = 1u;
          }

          for (realm = 0u; realm <= 1u; ++realm)
          {
            access_pas = realm ? REALM_PAS : NONSECURE_PAS;
            if (val_add_mmu_entry_el3(va, access_address & ~(granule - 1u),
                                      mmio_attrs | LOWER_ATTRS(PAS_ATTR(access_pas))))
              goto cleanup;

            /* Discard records left by earlier captures before monitoring this read. */
            while (val_exerciser_get_transaction_record_by_bdf(bdf, &record) == ACS_STATUS_PASS)
              ;

            /* Monitor only the stimulus, then match its address and attributes. */
            if (val_exerciser_ops(START_TXN_MONITOR, 0u, instance))
              goto cleanup;
            monitor_started = 1u;
            access_value = 0u;
            if (val_memory_read_el3(va + (access_address & (granule - 1u)), &access_value))
            {
              status = ACS_STATUS_FAIL;
              goto cleanup;
            }
            if (val_exerciser_ops(STOP_TXN_MONITOR, 0u, instance))
              goto cleanup;
            monitor_started = 0u;

            case_status = 0u;
            for (index = 0u; index < 32u; ++index)
            {
              if (val_exerciser_get_transaction_record_by_bdf(bdf, &record) != ACS_STATUS_PASS)
                break;
              if (record.address == access_address &&
                  (record.attributes & EXERCISER_TXN_ATTR_READ))
              {
                case_status = 1u;
                break;
              }
            }
            if (!case_status)
            {
              val_print(ACS_PRINT_ERR, " Outgoing request trace unavailable", 0);
              status = ACS_STATUS_FAIL;
              goto cleanup;
            }

            value = record.attributes & (EXERCISER_TXN_ATTR_T | EXERCISER_TXN_ATTR_XT);
            expected = (realm ? EXERCISER_TXN_ATTR_T : 0u) |
                       ((realm && xt) ? EXERCISER_TXN_ATTR_XT : 0u);
            val_print(ACS_PRINT_TEST, " RP XT Enable: %u", xt);
            val_print(ACS_PRINT_TEST, " PE Realm PAS: %u", realm);
            val_print(ACS_PRINT_TEST, " Observed request T/XT: 0x%x", value);
            if (value != expected)
            {
              val_print(ACS_PRINT_ERR, " Expected request T/XT: 0x%x", expected);
              status = ACS_STATUS_FAIL;
              goto cleanup;
            }
          }
        }

        status = ACS_STATUS_PASS;
        goto cleanup;
      }

      /* Incoming and ATC need NS and Realm mappings for this StreamID. */
      ns_master.smmu_index = val_iovirt_get_rc_smmu_index(PCIE_EXTRACT_BDF_SEG(bdf),
                                                          PCIE_CREATE_BDF_PACKED(bdf));
      if (ns_master.smmu_index == ACS_INVALID_INDEX)
      {
        status = ACS_STATUS_SKIP;
        goto cleanup;
      }

      if (val_smmu_read_r_idr3(ns_master.smmu_index, &idr))
      {
        status = ACS_STATUS_ERR;
        goto cleanup;
      }

      if (!(idr & SMMU_R_IDR3_XT_MASK))
      {
        val_print(ACS_PRINT_WARN, " Associated SMMU does not support XT", 0);
        status = ACS_STATUS_SKIP;
        goto cleanup;
      }

      if (val_iovirt_get_device_info(PCIE_CREATE_BDF_PACKED(bdf),
                                     PCIE_EXTRACT_BDF_SEG(bdf), &device, &ns_master.streamid,
                                     &its))
      {
        status = ACS_STATUS_ERR;
        goto cleanup;
      }

      realm_master = ns_master;
      realm_master.stage2 = 1u;
      realm_master.rme_nscfg = SMMU_NSCFG_CHECK_INCOMING;
      page_size = val_memory_page_size();
      if (page_size < 2u * DMA_BYTES || page_size != val_get_min_tg())
      {
        status = ACS_STATUS_SKIP;
        goto cleanup;
      }

      /* Validate physical contiguity before installing identity mappings. */
      allocation = val_memory_alloc_pages(1u);
      if (!allocation)
      {
        status = ACS_STATUS_ERR;
        goto cleanup;
      }

      pa = (uint64_t)val_memory_virt_to_phys(allocation);
      if (!pa || pa > UINT64_MAX - page_size ||
          (uint64_t)val_memory_virt_to_phys((uint8_t *)allocation + page_size - 1u) !=
              pa + page_size - 1u)
      {
        status = ACS_STATUS_ERR;
        goto cleanup;
      }

      va = val_get_free_va(page_size);
      val_memory_set(allocation, page_size, 0);
      val_pe_cache_clean_invalidate_range((uint64_t)allocation, page_size);
      if (val_smmu_enable(ns_master.smmu_index))
      {
        status = ACS_STATUS_ERR;
        goto cleanup;
      }

      enabled = 1u;
      val_memory_set(memory, sizeof(memory), 0);

      /* Create the NS stage-1 identity mapping first. */
      memory[0].virtual_address = pa;
      memory[0].physical_address = pa;
      memory[0].length = page_size;
      memory[0].attributes = PGT_STAGE1_AP_RW;
      ns_pgt.ias = val_smmu_get_info(SMMU_IN_ADDR_SIZE, ns_master.smmu_index);
      ns_pgt.oas = val_smmu_get_info(SMMU_OUT_ADDR_SIZE, ns_master.smmu_index);
      ns_pgt.stage = PGT_STAGE1;
      ns_pgt.mair = val_pe_reg_read(MAIR_ELx);
      if (val_pe_reg_read_tcr(0, &ns_pgt.tcr) || val_pgt_create(memory, &ns_pgt))
      {
        status = ACS_STATUS_ERR;
        goto cleanup;
      }

      ns_created = 1u;
      /* A failed map can leave an STE installed; cleanup must detach it. */
      ns_mapped = 1u;
      if (val_smmu_map(ns_master, ns_pgt))
      {
        status = ACS_STATUS_ERR;
        goto cleanup;
      }

      /* Create the Realm stage-2 mapping for the same physical allocation. */
      memory[0].attributes = PGT_STAGE2_AP_RW;
      realm_pgt.ias = ns_pgt.ias;
      realm_pgt.oas = ns_pgt.oas;
      realm_pgt.stage = PGT_STAGE2;

      /* Map the descriptors before EL3 creates the Realm page tables. */
      if (val_memory_map_el3_data((uint64_t)memory, sizeof(memory), NONSECURE_PAS) ||
          val_memory_map_el3_data((uint64_t)&realm_pgt, sizeof(realm_pgt), NONSECURE_PAS) ||
          val_memory_map_el3_data((uint64_t)&realm_master, sizeof(realm_master), NONSECURE_PAS))
      {
        status = ACS_STATUS_ERR;
        goto cleanup;
      }

      if (val_pe_get_vtcr(&realm_pgt.vtcr) || val_rlm_pgt_create(memory, &realm_pgt))
      {
        status = ACS_STATUS_ERR;
        goto cleanup;
      }

      realm_created = 1u;
      if (val_smmu_rlm_map_el3(&realm_master, &realm_pgt))
      {
        status = ACS_STATUS_ERR;
        goto cleanup;
      }

      realm_mapped = 1u;

      if (phase == INCOMING_REQUESTS)
      {
        /* Incoming requests: baseline, Realm, PAS mismatch, recovery,
         * Unknown PAS outputs, Realm-to-NS, then RP XT override.
         * All requests are untranslated.
         */
        status = ACS_STATUS_ERR;
        for (index = 0u; index < sizeof(stimuli) / sizeof(stimuli[0]); ++index)
        {
          val_print(ACS_PRINT_TEST, (char8_t *)stimuli[index].name, 0);
          case_status = ACS_STATUS_PASS;
          if (stimuli[index].disable_rp_xt)
          {
            /* Only the NS STE may complete this case. A leaked XT must select
             * an invalid Realm STE instead of the preceding NS-output mapping.
             */
            if (val_smmu_rlm_unmap_el3(&realm_master))
              goto cleanup;

            realm_mapped = 0u;
            /* Stop and unlock before changing XT; reestablish IDE before RUN. */
            if (val_ide_set_sel_stream_lock(rp_bdf, STREAM_INDEX, 0u) ||
                val_device_unlock(bdf))
              goto cleanup;

            tdi_running = 0u;
            if (val_ide_set_sel_stream(rp_bdf, STREAM_INDEX, SEL_IDE_STREAM_ENABLE_MASK, 0u) ||
                val_ide_set_sel_stream(rp_bdf, STREAM_INDEX, SEL_IDE_XT_ENABLE_MASK, 0u) ||
                val_pcie_ide_establish(bdf, rp_bdf, STREAM_INDEX, stream_id,
                                      PCIE_CREATE_BDF_PACKED(bdf)) ||
                val_get_sel_str_status(rp_bdf, STREAM_INDEX, &state) ||
                state != STREAM_STATE_SECURE ||
                val_ide_set_sel_stream_lock(rp_bdf, STREAM_INDEX, 1u) ||
                val_device_lock(bdf, xt_mode))
              goto cleanup;

            tdi_running = 1u;
          }

          if (val_add_gpt_entry_el3(pa, stimuli[index].realm ? GPT_REALM : GPT_NONSECURE))
            goto cleanup;

          gpt_changed = 1u;
          access_pas = stimuli[index].realm ? REALM_PAS : NONSECURE_PAS;
          if (val_smmu_gpt_invalidate_el3(&realm_master) ||
              val_add_mmu_entry_el3(va, pa,
                                    mmio_attrs | LOWER_ATTRS(PAS_ATTR(access_pas))))
            goto cleanup;

          /* A Realm case must not silently succeed through the NS STE. */
          if (stimuli[index].ns_context && !ns_mapped)
          {
            ns_mapped = 1u;
            if (val_smmu_map(ns_master, ns_pgt))
              goto cleanup;
          }

          if (!stimuli[index].ns_context && ns_mapped)
          {
            if (val_smmu_unmap(ns_master))
              goto cleanup;
            ns_mapped = 0u;
          }

          /* Realm-context NS requests need an NS stage-2 output. Unmap before
           * replacing the tables so cached translations cannot retain Realm PAS.
           */
          if (!stimuli[index].realm && !stimuli[index].ns_context)
          {
            if (val_smmu_rlm_unmap_el3(&realm_master))
              goto cleanup;

            realm_mapped = 0u;
            if (val_rlm_pgt_destroy(&realm_pgt))
              goto cleanup;

            realm_created = 0u;
            val_memory_set(&realm_pgt, sizeof(realm_pgt), 0);
            memory[0].attributes = PGT_STAGE2_AP_RW | PGT_STAGE2_RME_NS_MASK;
            realm_pgt.ias = ns_pgt.ias;
            realm_pgt.oas = ns_pgt.oas;
            realm_pgt.stage = PGT_STAGE2;
            if (val_pe_get_vtcr(&realm_pgt.vtcr) || val_rlm_pgt_create(memory, &realm_pgt))
              goto cleanup;

            realm_created = 1u;
            if (val_smmu_rlm_map_el3(&realm_master, &realm_pgt))
              goto cleanup;

            realm_mapped = 1u;
          }

          if (val_memory_set_el3((void *)va, DMA_BYTES, 0u))
            goto cleanup;

          /* Transfer 0 clears exerciser scratch with a known-good read.
           * Transfer 1 supplies the case stimulus; transfer 2 copies back for
           * byte comparison. Rejected reads must leave the destination intact.
           */
          for (transfer = 0u; transfer < 3u; ++transfer)
          {
            if (transfer == 1u)
            {
              if (val_memory_set_el3((void *)va, DMA_BYTES, stimuli[index].pattern) ||
                  val_memory_set_el3((void *)(va + DMA_BYTES), DMA_BYTES, 0xCDu) ||
                  (stimuli[index].reject &&
                   val_smmu_last_rlm_event_el3(ns_master.smmu_index, &before, &word, &address)))
                goto cleanup;

              /* ACK below requires exactly the new fault to be pending. */
              if (stimuli[index].reject && word != 0u)
              {
                val_print(ACS_PRINT_WARN, " Realm event queue is not empty", 0);
                status = ACS_STATUS_SKIP;
                goto cleanup;
              }

              val_print(ACS_PRINT_TEST, " Incoming programmed T/XT: 0x%x", stimuli[index].tee);
            }

            attributes = stimuli[index].tee;
            if (transfer == 0u)
              attributes = stimuli[index].ns_context
                               ? 0u
                               : (stimuli[index].realm ? EXERCISER_TEE_XT | EXERCISER_TEE_T
                                                          : EXERCISER_TEE_XT);
            attributes |= EXERCISER_TEE_PROGRAMMED;
            dma_address = pa + (transfer == 2u ? DMA_BYTES : 0u);
            direction = transfer == 2u ? EDMA_FROM_DEVICE : EDMA_TO_DEVICE;

            /* The exerciser clears AT after DMA; program and verify each request. */
            if (val_exerciser_set_param(CFG_TXN_ATTRIBUTES, TXN_ADDR_TYPE, AT_UNTRANSLATED,
                                        instance) ||
                val_exerciser_set_param(EXERCISER_TEE_ATTRIBUTES, attributes, 0u, instance) ||
                val_exerciser_get_param(EXERCISER_TEE_ATTRIBUTES, &tee_readback, &dma_control,
                                        instance) ||
                tee_readback != attributes || ((dma_control >> 10) & 3u) != 1u ||
                val_exerciser_set_param(DMA_ATTRIBUTES, dma_address, DMA_BYTES, instance))
              goto cleanup;

            dma_status = val_exerciser_ops(START_DMA, direction, instance);
            if (dma_status)
            {
              val_print(ACS_PRINT_DEBUG, " DMA status: 0x%x", dma_status);
              val_print(ACS_PRINT_DEBUG, " DMA PA: 0x%lx", dma_address);
              val_print(ACS_PRINT_DEBUG, " Programmed attributes: 0x%x", attributes);
            }

            if (transfer == 1u && stimuli[index].reject)
            {
              /* Require a new matching fault, not an unrelated DMA failure. */
              if (!dma_status ||
                  val_smmu_last_rlm_event_el3(ns_master.smmu_index, &after, &word, &address) ||
                  before == after || (word & 0xffu) != REALM_EVENT_PERMISSION ||
                  (word >> 32) != realm_master.streamid || address != pa)
              {
                case_status = ACS_STATUS_FAIL;
                break;
              }

              if (val_smmu_ack_rlm_event_el3(ns_master.smmu_index, after))
                goto cleanup;

              val_print(ACS_PRINT_TEST, " Fresh Realm F_PERMISSION for SID: 0x%x",
                        realm_master.streamid);
              break;
            }

            if (dma_status)
            {
              if (transfer == 0u)
                val_print(ACS_PRINT_ERR, " Scratch-clear positive control failed", 0);
              case_status = ACS_STATUS_FAIL;
              break;
            }
          }

          if (case_status == ACS_STATUS_PASS)
          {
            for (offset = 0u; offset < DMA_BYTES; offset += sizeof(uint32_t))
            {
              value = 0u;
              if (val_memory_read_el3(va + DMA_BYTES + offset, &value))
                goto cleanup;

              expected =
                  stimuli[index].reject ? 0xCDCDCDCDu : stimuli[index].pattern * 0x01010101u;
              if (value != expected)
              {
                case_status = ACS_STATUS_FAIL;
                break;
              }
            }
          }

          if (case_status == ACS_STATUS_PASS)
            val_print(ACS_PRINT_TEST, " DMA subcase verified, expected rejection: %u",
                      stimuli[index].reject);

          if (case_status != ACS_STATUS_PASS)
          {
            val_print(ACS_PRINT_ERR, " Incoming subcase failed: %u", index + 1u);
            status = ACS_STATUS_FAIL;
            goto cleanup;
          }
        }

        status = ACS_STATUS_PASS;
        goto cleanup;
      }

      /* ATC: enable ATS outside RUN, then check the invalidate trace. */
      if (val_pcie_find_capability(bdf, PCIE_ECAP, ECID_ATS, &ats_cap))
      {
        status = ACS_STATUS_SKIP;
        goto cleanup;
      }

      /* Change ATS outside RUN, then reestablish IDE before locking again. */
      if (val_pcie_read_cfg(bdf, ats_cap + ATS_CTRL, &ats_saved) ||
          val_ide_set_sel_stream_lock(rp_bdf, 1u, 0u) || val_device_unlock(bdf))
      {
        status = ACS_STATUS_ERR;
        goto cleanup;
      }

      tdi_running = 0u;
      val_pcie_write_cfg(bdf, ats_cap + ATS_CTRL, ats_saved | ATS_CACHING_EN);
      ats_changed = 1u;
      if (val_pcie_read_cfg(bdf, ats_cap + ATS_CTRL, &ats_control) ||
          !(ats_control & ATS_CACHING_EN) ||
          val_pcie_ide_establish(bdf, rp_bdf, 1u, stream_id,
                                 PCIE_CREATE_BDF_PACKED(bdf)) ||
          val_ide_set_sel_stream_lock(rp_bdf, 1u, 1u) ||
          val_device_lock(bdf, xt_mode))
      {
        status = ACS_STATUS_ERR;
        goto cleanup;
      }

      tdi_running = 1u;

      if (!(val_smmu_read_cfg(SMMUv3_IDR0, ns_master.smmu_index) & (1u << 10)))
      {
        val_print(ACS_PRINT_WARN, " SMMU ATS is unavailable", 0);
        status = ACS_STATUS_SKIP;
        goto cleanup;
      }

      /* An empty ATC is sufficient to observe the outgoing message. */
      if (val_exerciser_ops(ATS_INV_CACHE, 0u, instance) ||
          val_exerciser_get_param(ATS_RES_ATTRIBUTES, &response, &ats_status, instance) ||
          (ats_status & EXERCISER_ATS_CACHEABLE))
        goto cleanup;

      /* A previous capture must not satisfy this invalidate check. */
      while (val_exerciser_get_transaction_record_by_bdf(bdf, &record) == ACS_STATUS_PASS)
        ;

      if (val_exerciser_ops(START_TXN_MONITOR, 0u, instance))
        goto cleanup;
      monitor_started = 1u;
      if (val_smmu_rlm_atc_invalidate_el3(realm_master.smmu_index, realm_master.streamid))
        goto cleanup;
      if (val_exerciser_ops(STOP_TXN_MONITOR, 0u, instance))
        goto cleanup;
      monitor_started = 0u;

      /* The cleared capture must contain only the invalidate stimulus. */
      if (val_exerciser_get_transaction_record_by_bdf(bdf, &record) != ACS_STATUS_PASS)
      {
        val_print(ACS_PRINT_ERR, " ATC invalidate trace unavailable", 0);
        status = ACS_STATUS_FAIL;
        goto cleanup;
      }
      value = record.attributes & (EXERCISER_TXN_ATTR_T | EXERCISER_TXN_ATTR_XT);
      if (!(record.attributes & EXERCISER_TXN_ATTR_READ) ||
          (record.attributes & EXERCISER_TXN_ATTR_CONFIG) ||
          val_exerciser_get_transaction_record_by_bdf(bdf, &record) == ACS_STATUS_PASS)
      {
        val_print(ACS_PRINT_ERR, " ATC capture contains another transaction", 0);
        status = ACS_STATUS_FAIL;
        goto cleanup;
      }
      val_print(ACS_PRINT_TEST, " ATC invalidate observed T/XT: 0x%x", value);
      if (value != EXERCISER_TXN_ATTR_T)
      {
        status = ACS_STATUS_FAIL;
        goto cleanup;
      }

      status = ACS_STATUS_PASS;

cleanup:
      cleanup_failed = monitor_started ? val_exerciser_ops(STOP_TXN_MONITOR, 0u, instance) : 0u;
      if (gpt_saved)
        cleanup_failed |= val_add_gpt_entry_el3(access_address, original_gpi);

      if (realm_mapped)
        cleanup_failed |= val_smmu_rlm_unmap_el3(&realm_master);
      if (ns_mapped)
        cleanup_failed |= val_smmu_unmap(ns_master);
      if (gpt_changed)
      {
        cleanup_failed |= val_add_gpt_entry_el3(pa, GPT_NONSECURE);
        if (enabled)
          cleanup_failed |= val_smmu_gpt_invalidate_el3(&realm_master);
      }

      if (enabled)
        cleanup_failed |= val_smmu_disable(ns_master.smmu_index);

      /* Do not free translation tables if teardown could not stop their use. */
      if (realm_created && !cleanup_failed)
        cleanup_failed |= val_rlm_pgt_destroy(&realm_pgt);
      if (ns_created && !cleanup_failed)
        val_pgt_destroy(ns_pgt);
      if (allocation && !cleanup_failed)
        val_memory_free_pages(allocation, 1u);
      if (cleanup_failed)
        status = ACS_STATUS_ERR;
      /* Restore ATS outside RUN, then restore the saved IDE controls below. */
      if (ats_changed)
      {
        if (tdi_running)
        {
          if (val_ide_set_sel_stream_lock(rp_bdf, 1u, 0u) || val_device_unlock(bdf))
            status = ACS_STATUS_ERR;
          else
            tdi_running = 0u;
        }

        if (val_exerciser_ops(ATS_INV_CACHE, 0u, instance))
          status = ACS_STATUS_ERR;
        val_pcie_write_cfg(bdf, ats_cap + ATS_CTRL, ats_saved);
      }

      /* Stop the TDI before restoring the saved IDE and RP controls. */
      if (configured)
      {
        cleanup_failed |= val_ide_set_sel_stream_lock(rp_bdf, STREAM_INDEX, 0u);
        cleanup_failed |= val_device_unlock(bdf);
        cleanup_failed |= val_ide_set_sel_stream_lock(rp_bdf, STREAM_INDEX,
                                                      (saved_ctl2 & STREAM_LOCK) != 0u);
        cleanup_failed |= val_ide_set_sel_stream(rp_bdf, STREAM_INDEX,
                                                 SEL_IDE_STREAM_ENABLE_MASK, 0u);
        cleanup_failed |= val_ide_set_sel_stream(bdf, STREAM_INDEX,
                                                 SEL_IDE_STREAM_ENABLE_MASK, 0u);

        for (port = 0u; port < 2u; ++port)
        {
          val_pcie_write_cfg(ports[port], control_offset[port],
                             saved[port][0] & ~SEL_IDE_STREAM_ENABLE_MASK);
          val_pcie_write_cfg(ports[port], control_offset[port] + 8u, saved[port][1]);
          val_pcie_write_cfg(ports[port], control_offset[port] + 12u, saved[port][2]);
          val_pcie_write_cfg(ports[port], control_offset[port], saved[port][0]);

          if (val_pcie_read_cfg(ports[port], control_offset[port], &value) ||
              value != saved[port][0])
            cleanup_failed = 1u;
        }

        if (!(saved_ctl1 & (1u << RMEDA_CTL1_TDISP_EN)))
          cleanup_failed |= val_pcie_disable_tdisp(rp_bdf);
        cleanup_failed |= val_exerciser_set_param(EXERCISER_TEE_ATTRIBUTES, 0u, 0u, instance);
      }

      if (cleanup_failed || (status != ACS_STATUS_PASS && status != ACS_STATUS_SKIP))
      {
        val_print(ACS_PRINT_ERR, " RJXRNG failed in phase %u", phase);
        val_set_status(pe_index, "FAIL", 01);
        return;
      }

      if (applicable && status == ACS_STATUS_PASS)
        tested++;
      else if (applicable && status == ACS_STATUS_SKIP)
        skipped++;
    }

    /* Continue independent phases so incomplete coverage cannot hide a failure. */
    if (!tested || skipped || unknown)
    {
      val_print(ACS_PRINT_WARN, " RJXRNG phase has incomplete coverage: %u", phase);
      incomplete = 1u;
    }
  }

  if (incomplete)
    val_set_status(pe_index, "SKIP", 02);
  else
    val_set_status(pe_index, "PASS", 01);
}

uint32_t
da_rjxrng_request_attributes_entry(uint32_t num_pe)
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
