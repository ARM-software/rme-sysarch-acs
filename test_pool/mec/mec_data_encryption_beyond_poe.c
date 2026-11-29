/** @file
 * Copyright (c) 2026, Arm Limited or its affiliates. All rights reserved.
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
#include "val/include/val_pe.h"
#include "val/include/val_el32.h"
#include "val/include/val_mem_interface.h"
#include "val/include/val_mec.h"

#define TEST_NAME "mec_data_encryption_beyond_poe"
#define TEST_DESC "Check data encryption after PoE and PoPA maintenance"
#define TEST_RULE "RMYWVB"

#define MECID1 0x1
#define MECID2 0x2

/*
 * 1. Map scratch memory through Realm PAS and enable MEC if needed.
 * 2. Write data using MECID1 and perform cache maintenance to PoE.
 * 3. Read the same address using MECID2 and require different data.
 * 4. Repeat the write, maintenance and read sequence for PoPA.
 * 5. Clean scratch memory and restore the original MECID and MEC enable state.
 */
static void
payload(void)
{
  uint32_t index = val_pe_get_index_mpid(val_pe_get_mpid());
  uint32_t saved_enabled, saved_mecid, attr, point;
  uint32_t status = ACS_STATUS_FAIL;
  uint64_t PA, VA_RL, size, data_wt_rl, data_rd_rl;
  const uint8_t points[] = {PoE, PoPA};

  if (!val_is_mec_supported())
  {
      val_print(ACS_PRINT_WARN, " MEC is not supported", 0);
      val_set_status(index, "SKIP", 01);
      return;
  }

  size = val_get_min_tg();
  PA = val_get_free_pa(size, size);
  VA_RL = val_get_free_va(size);
  attr = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(NON_SHAREABLE) | PGT_ENTRY_AP_RW);

  if (val_add_gpt_entry_el3(PA, GPT_ANY))
  {
      val_print(ACS_PRINT_ERR, " GPT mapping failed for PA: 0x%llx", PA);
      val_set_status(index, "FAIL", 01);
      return;
  }
  if (val_add_mmu_entry_el3(VA_RL, PA, attr | LOWER_ATTRS(PAS_ATTR(REALM_PAS))))
  {
      val_print(ACS_PRINT_ERR, " MMU mapping failed for VA: 0x%llx", VA_RL);
      val_set_status(index, "FAIL", 02);
      return;
  }
  if (val_rlm_get_mec_state(&saved_enabled) || val_rlm_get_mecid(&saved_mecid))
  {
      val_print(ACS_PRINT_ERR, " Failed to save PE MEC context", 0);
      val_set_status(index, "FAIL", 03);
      return;
  }
  if (!saved_enabled && val_rlm_enable_mec())
      goto restore_mec;

  for (point = 0; point < 2U; ++point)
  {
      val_print(ACS_PRINT_TEST, " Checking Realm MECID contexts at point: %u", points[point]);
      /* Reusing the PA requires removing copies left by the previous iteration. */
      if (val_data_cache_ops_by_pa_el3(PA, REALM_PAS) ||
          val_rlm_configure_mecid(MECID1))
          goto restore_mec;

      /* Write through Realm PAS using MECID1, as in val_mec_validate_mecid(). */
      data_wt_rl = RANDOM_DATA_4;
      shared_data->num_access = 1;
      shared_data->shared_data_access[0].addr = VA_RL;
      shared_data->shared_data_access[0].data = data_wt_rl;
      shared_data->shared_data_access[0].access_type = WRITE_DATA;
      if (val_pe_access_mut_el3())
      {
          val_print(ACS_PRINT_ERR, " Access MUT failure for VA: 0x%llx", VA_RL);
          goto restore_mec;
      }

      if (points[point] == PoPA) {
          if (val_data_cache_ops_by_pa_el3(PA, REALM_PAS))
          {
              val_print(ACS_PRINT_ERR, " CMO till PoPA failed for PA: 0x%llx", PA);
              goto restore_mec;
          }
      } else if (points[point] == PoE) {
          if (val_cmo_to_poe(PA))
          {
              val_print(ACS_PRINT_ERR, " CMO till PoE failed for PA: 0x%llx", PA);
              goto restore_mec;
          }
      }

      if (val_rlm_configure_mecid(MECID2))
      {
          val_print(ACS_PRINT_ERR, " MECID configuration failed for MECID: 0x%lx", MECID2);
          goto restore_mec;
      }

      shared_data->num_access = 1;
      shared_data->shared_data_access[0].addr = VA_RL;
      shared_data->shared_data_access[0].access_type = READ_DATA;
      if (val_pe_access_mut_el3())
      {
          val_print(ACS_PRINT_ERR, " MUT access failed for VA: 0x%llx after CMO", VA_RL);
          goto restore_mec;
      }
      data_rd_rl = shared_data->shared_data_access[0].data;
      if (data_rd_rl == data_wt_rl)
      {
          val_print(ACS_PRINT_ERR, " Different MECIDs returned the original data", 0);
          goto restore_mec;
      }
  }
  status = ACS_STATUS_PASS;

restore_mec:
  /* Flush test contexts before restoring the caller's MEC settings. */
  if (val_data_cache_ops_by_pa_el3(PA, REALM_PAS))
  {
      val_print(ACS_PRINT_ERR, " Failed to clean MEC scratch memory", 0);
      status = ACS_STATUS_FAIL;
  }
  if (val_rlm_configure_mecid(saved_mecid))
  {
      val_print(ACS_PRINT_ERR, " Failed to restore PE MECID", 0);
      status = ACS_STATUS_FAIL;
  }
  if (!saved_enabled && val_rlm_disable_mec())
  {
      val_print(ACS_PRINT_ERR, " Failed to restore MEC enable state", 0);
      status = ACS_STATUS_FAIL;
  }
  val_set_status(index, status == ACS_STATUS_PASS ? "PASS" : "FAIL", 04);

}

uint32_t
mec_data_encryption_beyond_poe_entry(uint32_t num_pe)
{
  uint32_t status;

  num_pe = 1;
  status = val_initialize_test(TEST_NAME, TEST_DESC, num_pe, TEST_RULE);
  if (status != ACS_STATUS_SKIP)
      val_run_test_payload(num_pe, payload, 0);
  status = val_check_for_error(num_pe);
  val_report_status(0, "END");
  return status;
}
