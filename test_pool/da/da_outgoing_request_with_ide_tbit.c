/** @file
 * Copyright (c) 2024-2026, Arm Limited or its affiliates. All rights reserved.
 * SPDX-License-Identifier : Apache-2.0

 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use
 * this file except in compliance with the License.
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
#include "val/include/val_da.h"

#define TEST_NAME "da_outgoing_request_with_ide_tbit"
#define TEST_DESC "Check outgoing request with IDE-Tbit = 1               "
#define TEST_RULE "RDVKPF"

#define STREAM_INDEX 1u
#define STREAM_LOCK  1u

static
void
payload(void)
{
  pcie_device_bdf_table *table = val_pcie_bdf_table_ptr();
  uint32_t pe_index = val_pe_get_index_mpid(val_pe_get_mpid());
  uint32_t index, rp, ep, da_cap, ide_cap, control_offset, control, state;
  uint32_t xt_supported, xt_case, status, failed, tdisp_changed;
  uint32_t tested = 0u, incomplete = 0u, test_fails = 0u;
  uint64_t bar_base, va, granule = val_get_min_tg();
  uint64_t attrs = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE) |
                               GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW |
                               PAS_ATTR(ROOT_PAS));

  if (!table || !table->num_entries)
  {
    val_print(ACS_PRINT_WARN, " No PCIe BDF entries discovered", 0);
    val_set_status(pe_index, "SKIP", 01);
    return;
  }

  for (index = 0; index < table->num_entries; ++index)
  {
    rp = table->device[index].bdf;
    if (val_pcie_device_port_type(rp) != RP || val_pcie_find_da_capability(rp, &da_cap))
      continue;

    /* An RP-local BAR does not exercise the downstream link. */
    if (val_pcie_get_downstream_function(rp, &ep) || val_pcie_device_port_type(ep) != EP)
    {
      val_print(ACS_PRINT_WARN, " No downstream endpoint for RP 0x%x", rp);
      incomplete = 1u;
      continue;
    }

    val_pcie_get_mmio_bar(ep, &bar_base);
    if (!bar_base)
    {
      val_print(ACS_PRINT_WARN, " No MMIO BAR for endpoint 0x%x", ep);
      incomplete = 1u;
      continue;
    }

    /* Map the endpoint BAR once for both Root PAS reads. */
    va = val_get_free_va(granule);
    if (!va || val_add_mmu_entry_el3(va, bar_base & ~(granule - 1u), attrs) ||
        val_pcie_read_cfg(rp, da_cap + RMEDA_CTL1, &control))
    {
      test_fails++;
      continue;
    }
    va += bar_base & (granule - 1u);

    tdisp_changed = !(control & (1u << RMEDA_CTL1_TDISP_EN));
    if (tdisp_changed && val_pcie_enable_tdisp(rp))
    {
      test_fails++;
      continue;
    }

    /* Keep the legacy Root PAS read independent of IDE setup. */
    for (xt_case = 0u; xt_case < 2u; ++xt_case)
    {
      if (xt_case)
      {
        if (val_ide_get_xt_support(rp, &xt_supported))
        {
          test_fails++;
          break;
        }
        if (!xt_supported)
        {
          val_print(ACS_PRINT_TEST, " XT not supported on RP 0x%x, legacy case only", rp);
          break;
        }

        /* Locate the first Selective IDE control after any Link IDE blocks. */
        if (val_pcie_find_capability(rp, PCIE_ECAP, ECID_IDE, &ide_cap) ||
            val_pcie_read_cfg(rp, ide_cap + IDE_CAP_REG, &control))
        {
          test_fails++;
          break;
        }
        control_offset = ide_cap + IDE_CAP_REG_SIZE + SEL_IDE_CAP_CNTRL_REG;
        if (control & LINK_IDE_STR_MASK)
          control_offset += (((control & NUM_TC_SUPP_MASK) >> NUM_TC_SUPP_SHIFT) + 1u) *
                            LINK_IDE_BLK_SIZE;

        if (val_pcie_read_cfg(rp, da_cap + RMEDA_CTL2, &control))
        {
          test_fails++;
          break;
        }
        if (control & STREAM_LOCK)
        {
          val_print(ACS_PRINT_WARN, " RP stream already locked on 0x%x", rp);
          incomplete = 1u;
          break;
        }

        /* A Secure stream excludes the independent PCIe Insecure discard path. */
        status = ACS_STATUS_ERR;
        if (val_ide_set_sel_stream(rp, STREAM_INDEX, SEL_IDE_STREAM_ENABLE_MASK, 0u) ||
            val_ide_set_sel_stream(rp, STREAM_INDEX, SEL_IDE_XT_ENABLE_MASK,
                                   SEL_IDE_XT_ENABLE_MASK))
          goto cleanup_stream;

        status = val_pcie_ide_establish(ep, rp, STREAM_INDEX, val_generate_stream_id(),
                                        PCIE_CREATE_BDF_PACKED(ep));
        if (status != ACS_STATUS_PASS)
          goto cleanup_stream;

        status = ACS_STATUS_ERR;
        if (val_pcie_read_cfg(rp, control_offset, &control) ||
            !(control & SEL_IDE_STREAM_ENABLE_MASK) || !(control & SEL_IDE_XT_ENABLE_MASK) ||
            val_get_sel_str_status(rp, STREAM_INDEX, &state) || state != STREAM_STATE_SECURE ||
            val_pcie_read_cfg(rp, da_cap + RMEDA_CTL2, &control) || (control & STREAM_LOCK))
          goto cleanup_stream;
      }

      status = ACS_STATUS_ERR;
      val_print(ACS_PRINT_TEST, " Outgoing Root PAS read on RP 0x%x", rp);
      val_print(ACS_PRINT_TEST, " XT case: %u", xt_case);
      shared_data->num_access = 1;
      shared_data->shared_data_access[0].addr = va;
      shared_data->shared_data_access[0].access_type = READ_DATA;
      if (val_pe_access_mut_el3())
        goto cleanup_stream;

      if ((uint32_t)shared_data->shared_data_access[0].data != PCIE_UNKNOWN_RESPONSE)
      {
        val_print(ACS_PRINT_ERR, " Request not rejected by RP 0x%x", rp);
        goto cleanup_stream;
      }
      status = ACS_STATUS_PASS;

    cleanup_stream:
      /* Unlock releases the IDE keys and BAR association independently of XT. */
      failed = 0u;
      if (xt_case)
      {
        failed = val_device_unlock(ep);
        failed |= val_ide_set_sel_stream(rp, STREAM_INDEX, SEL_IDE_STREAM_ENABLE_MASK, 0u);
        failed |= val_ide_set_sel_stream(rp, STREAM_INDEX, SEL_IDE_XT_ENABLE_MASK, 0u);
      }

      if (failed || (status != ACS_STATUS_PASS && status != ACS_STATUS_SKIP))
      {
        test_fails++;
        break;
      }
      if (status == ACS_STATUS_SKIP)
      {
        val_print(ACS_PRINT_WARN, " IDE setup unavailable on RP 0x%x", rp);
        incomplete = 1u;
        break;
      }
      tested++;
    }

    if (tdisp_changed && val_pcie_disable_tdisp(rp))
      test_fails++;
  }

  if (test_fails)
    val_set_status(pe_index, "FAIL", 01);
  else if (!tested || incomplete)
    val_set_status(pe_index, "SKIP", 01);
  else
    val_set_status(pe_index, "PASS", 01);
}

uint32_t
da_outgoing_request_with_ide_tbit_entry(uint32_t num_pe)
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
