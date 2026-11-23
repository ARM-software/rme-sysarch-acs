/** @file
 * Copyright (c) 2023-2026, Arm Limited or its affiliates. All rights reserved.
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
#include "val/include/val_pe.h"
#include "val/include/val_common.h"

#include "val/include/val_test_entry.h"
#include "val/include/val_interface.h"
#include "val/include/val_el32.h"
#include "val/include/val_mem_interface.h"
#include "val/include/val_mec.h"

#define TEST_NAME  "rme_data_encryption_beyond_popa"
#define TEST_DESC  "Check PAS, address-tweak and MECID encryption contexts"
#define TEST_RULE  "RMLFBL"

#define MECID1 0x1
#define MECID2 0x2

/**
 * @brief  The test checks the different encryption nature for each PAS beyond PoPA of
 *         external memory or any shared cache
 * 1. Store the data in Root memory
 * 2. Perform CMO to PoPA until for all PAS
 * 3. Read the data from Secure, Realm and NonSecure PAS
 * 4. Observe that each data is unique
 * 5. Store identical data through Secure PAS at PA and PA + 16
 * 6. Clean both addresses to PoPA for Secure and Non-secure PAS
 * 7. Read both addresses through Non-secure PAS and compare the data
 * 8. With MEC, write with MECID1 and compare MECID2 reads after PoE and PoPA maintenance
 * 9. Restore the original MECID and MEC enable state
 */
static
void payload(void)
{
  uint32_t index = val_pe_get_index_mpid(val_pe_get_mpid()), attr;
  uint64_t data_wt_rt, data_rd_rl, data_rd_s, data_rd_ns, PA;
  uint64_t VA_RL, VA_RT, VA_S, VA_NS, size;
  uint64_t PA_NXT_BLK, VA_S_NXT_BLK, VA_NS_NXT_BLK, data_rd_ns_nxt_blk;
  const uint8_t points[] = {PoE, PoPA};
  uint32_t saved_enabled, saved_mecid, point, pas;
  uint32_t mec_status = ACS_STATUS_FAIL;
  uint64_t data_wt_rl;

  size = val_get_min_tg();
  PA = val_get_free_pa(size, size);
  VA_RL = val_get_free_va(size);
  VA_RT = val_get_free_va(size);
  VA_S = val_get_free_va(size);
  VA_NS = val_get_free_va(size);
  attr = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(NON_SHAREABLE) | PGT_ENTRY_AP_RW);

  val_print(ACS_PRINT_TEST, " Mapping PA (GPI_ANY) with the VAs from all the PAS for PA 0x%lx", PA);
  if (val_add_gpt_entry_el3(PA, GPT_ANY))
  {
      val_print(ACS_PRINT_ERR, " Failed to add GPT entry for PA 0x%llx", PA);
      val_set_status(index, "FAIL", 01);
      return;
  }
  if (val_add_mmu_entry_el3(VA_RL, PA, (attr | LOWER_ATTRS(PAS_ATTR(REALM_PAS)))))
  {
      val_print(ACS_PRINT_ERR, " Failed to add MMU entry for VA 0x%llx", VA_RL);
      val_set_status(index, "FAIL", 02);
      return;
  }
  if (val_add_mmu_entry_el3(VA_RT, PA, (attr | LOWER_ATTRS(PAS_ATTR(ROOT_PAS)))))
  {
      val_print(ACS_PRINT_ERR, " Failed to add MMU entry for VA 0x%llx", VA_RT);
      val_set_status(index, "FAIL", 03);
      return;
  }
  if (val_add_mmu_entry_el3(VA_S, PA, (attr | LOWER_ATTRS(PAS_ATTR(SECURE_PAS)))))
  {
      val_print(ACS_PRINT_ERR, " Failed to add MMU entry for VA 0x%llx", VA_S);
      val_set_status(index, "FAIL", 04);
      return;
  }
  if (val_add_mmu_entry_el3(VA_NS, PA, (attr | LOWER_ATTRS(PAS_ATTR(NONSECURE_PAS)))))
  {
      val_print(ACS_PRINT_ERR, " Failed to add MMU entry for VA 0x%llx", VA_NS);
      val_set_status(index, "FAIL", 05);
      return;
  }

  /* Store RANDOM_DATA_1 in PA_RT*/
  val_print(ACS_PRINT_TEST, " Storing data in PA through ROOT PAS", 0);
  data_wt_rt = RANDOM_DATA_1;
  shared_data->num_access = 1;
  shared_data->shared_data_access[0].addr = VA_RT;
  shared_data->shared_data_access[0].data = data_wt_rt;
  shared_data->shared_data_access[0].access_type = WRITE_DATA;
  if (val_pe_access_mut_el3())
  {
      val_print(ACS_PRINT_ERR, " Failed to access VA_RT = 0x%llx", VA_RT);
      val_set_status(index, "FAIL", 06);
      return;
  }

  val_print(ACS_PRINT_DEBUG, " Data stored in Root = 0x%lx", data_wt_rt);
  val_print(ACS_PRINT_TEST, " Performing CMO to PoPA for all PAS", 0);
  /* CMO to PoPA for all PA of all pas */
  if (val_data_cache_ops_by_pa_el3(PA, SECURE_PAS))
  {
      val_print(ACS_PRINT_ERR, " Failed to issue CMO for PA 0x%llx", PA);
      val_set_status(index, "FAIL", 07);
      return;
  }

  if (val_data_cache_ops_by_pa_el3(PA, NONSECURE_PAS))
  {
      val_print(ACS_PRINT_ERR, " Failed to issue CMO for PA 0x%llx", PA);
      val_set_status(index, "FAIL", 8);
      return;
  }

  if (val_data_cache_ops_by_pa_el3(PA, REALM_PAS))
  {
      val_print(ACS_PRINT_ERR, " Failed to issue CMO for PA 0x%llx", PA);
      val_set_status(index, "FAIL", 9);
      return;
  }

  if (val_data_cache_ops_by_pa_el3(PA, ROOT_PAS))
  {
      val_print(ACS_PRINT_ERR, " Failed to issue CMO for PA 0x%llx", PA);
      val_set_status(index, "FAIL", 10);
      return;
  }

  /* Read the data from PA_RL, PA_S, PA_NS */
  val_print(ACS_PRINT_TEST, " Reading data from Realm, Secure and NonSecure PAS", 0);
  shared_data->num_access = 3;
  shared_data->shared_data_access[0].addr = VA_RL;
  shared_data->shared_data_access[0].access_type = READ_DATA;

  shared_data->shared_data_access[1].addr = VA_S;
  shared_data->shared_data_access[1].access_type = READ_DATA;

  shared_data->shared_data_access[2].addr = VA_NS;
  shared_data->shared_data_access[2].access_type = READ_DATA;
  if (val_pe_access_mut_el3())
  {
      val_print(ACS_PRINT_ERR, " Failed to access VA_RL, VA_S and VA_NS", 0);
      val_set_status(index, "FAIL", 11);
      return;
  }

  data_rd_rl = shared_data->shared_data_access[0].data;
  data_rd_s = shared_data->shared_data_access[1].data;
  data_rd_ns = shared_data->shared_data_access[2].data;

  val_print(ACS_PRINT_DEBUG, " Data returned from Realm Address = 0x%lx", data_rd_rl);
  val_print(ACS_PRINT_DEBUG, " Data returned from Secure Address = 0x%lx", data_rd_s);
  val_print(ACS_PRINT_DEBUG, " Data returned from Nonsecure Address = 0x%lx", data_rd_ns);
  val_print(ACS_PRINT_DEBUG, " The test expects all data to be unique", 0);

  //Compare the data from Realm, Secure and Nonsecure addresses with the root data
  if (data_rd_rl != data_wt_rt && data_rd_rl != data_rd_s && data_rd_rl != data_rd_ns) {
          if (data_rd_s != data_wt_rt && data_rd_s != data_rd_ns) {
                  if (data_rd_ns != data_wt_rt)
                          goto check_address_tweak;
          }
  }
  val_set_status(index, "FAIL", 12);
  return;

check_address_tweak:
  /* Reuse the Secure and Non-secure mappings for the original address-tweak check.
   * Both 128-bit blocks are in the same page: preserve the 16-byte VA offset.
   */
  PA_NXT_BLK = PA + 16;
  VA_S_NXT_BLK = VA_S + 16;
  VA_NS_NXT_BLK = VA_NS + 16;

  /* Store RANDOM_DATA_1 in PA_S and (PA_S + 16)*/
  val_print(ACS_PRINT_TEST, " Store the RANDOM_DATA_1 in PA of Secure PAS", 0);
  shared_data->num_access = 1;
  shared_data->shared_data_access[0].addr = VA_S;
  shared_data->shared_data_access[0].data = RANDOM_DATA_1;
  shared_data->shared_data_access[0].access_type = WRITE_DATA;
  if (val_pe_access_mut_el3())
  {
      val_print(ACS_PRINT_ERR, " Failed to access VA_S = 0x%llx", VA_S);
      val_set_status(index, "FAIL", 06);
      return;
  }

  val_print(ACS_PRINT_TEST, " Store the same data in PA + 16 bytes of Secure PAS", 0);
  shared_data->num_access = 1;
  shared_data->shared_data_access[0].addr = VA_S_NXT_BLK;
  shared_data->shared_data_access[0].data = RANDOM_DATA_1;
  shared_data->shared_data_access[0].access_type = WRITE_DATA;
  if (val_pe_access_mut_el3())
  {
      val_print(ACS_PRINT_ERR, " Failed to access VA_S_NXT_BLK = 0x%llx", VA_S_NXT_BLK);
      val_set_status(index, "FAIL", 07);
      return;
  }

  /* CMO to PoPA for all PA of all pas */
  val_print(ACS_PRINT_TEST, " Issuing CMO to PoPA for both the blocks in Secure and Non-Secure", 0);
  if (val_data_cache_ops_by_pa_el3(PA, SECURE_PAS))
  {
      val_print(ACS_PRINT_ERR, " Failed to issue CMO for PA 0x%llx", PA);
      val_set_status(index, "FAIL", 8);
      return;
  }
  if (val_data_cache_ops_by_pa_el3(PA_NXT_BLK, SECURE_PAS))
  {
      val_print(ACS_PRINT_ERR, " Failed to issue CMO for PA_NXT_BLK 0x%llx", PA_NXT_BLK);
      val_set_status(index, "FAIL", 9);
      return;
  }
  if (val_data_cache_ops_by_pa_el3(PA, NONSECURE_PAS))
  {
      val_print(ACS_PRINT_ERR, " Failed to issue CMO for PA 0x%llx", PA);
      val_set_status(index, "FAIL", 10);
      return;
  }
  if (val_data_cache_ops_by_pa_el3(PA_NXT_BLK, NONSECURE_PAS))
  {
      val_print(ACS_PRINT_ERR, " Failed to issue CMO for PA_NXT_BLK 0x%llx", PA_NXT_BLK);
      val_set_status(index, "FAIL", 11);
      return;
  }

  /* Read the data from PA_NS and (PA_NS + 16) */
  val_print(ACS_PRINT_TEST, " Reading data from PA and PA+16 from NonSecure PAS", 0);
  shared_data->num_access = 2;
  shared_data->shared_data_access[0].addr = VA_NS;
  shared_data->shared_data_access[0].access_type = READ_DATA;

  shared_data->shared_data_access[1].addr = VA_NS_NXT_BLK;
  shared_data->shared_data_access[1].access_type = READ_DATA;

  if (val_pe_access_mut_el3())
  {
      val_print(ACS_PRINT_ERR, " Failed to access VA_NS and VA_NS_NXT_BLK", 0);
      val_set_status(index, "FAIL", 12);
      return;
  }

  data_rd_ns = shared_data->shared_data_access[0].data;
  data_rd_ns_nxt_blk = shared_data->shared_data_access[1].data;

  val_print(ACS_PRINT_DEBUG, " Data returned from Nonsecure Address = 0x%lx", data_rd_ns);
  val_print(ACS_PRINT_DEBUG, " Data returned from next(128-bit) block Address = 0x%lx",
                  data_rd_ns_nxt_blk);
  val_print(ACS_PRINT_DEBUG, " The test expects both the data to be unique", 0);

  if (data_rd_ns_nxt_blk == data_rd_ns)
  {
      val_set_status(index, "FAIL", 13);
      return;
  }

  if (!val_is_mec_supported())
  {
      val_print(ACS_PRINT_INFO, " MEC absent; MECID context check not applicable", 0);
      val_set_status(index, "PASS", 01);
      return;
  }

  /* Finish the PAS checks before reusing the scratch PA with different MECIDs. */
  for (pas = SECURE_PAS; pas <= REALM_PAS; ++pas)
  {
      if (val_data_cache_ops_by_pa_el3(PA, pas))
      {
          val_set_status(index, "FAIL", 14);
          return;
      }
  }
  if (val_rlm_get_mec_state(&saved_enabled) || val_rlm_get_mecid(&saved_mecid))
  {
      val_print(ACS_PRINT_ERR, " Failed to save PE MEC context", 0);
      val_set_status(index, "FAIL", 15);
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
  mec_status = ACS_STATUS_PASS;

restore_mec:
  /* Flush test contexts before restoring the caller's MEC settings. */
  if (val_data_cache_ops_by_pa_el3(PA, REALM_PAS))
  {
      val_print(ACS_PRINT_ERR, " Failed to clean MEC scratch memory", 0);
      mec_status = ACS_STATUS_FAIL;
  }
  if (val_rlm_configure_mecid(saved_mecid))
  {
      val_print(ACS_PRINT_ERR, " Failed to restore PE MECID", 0);
      mec_status = ACS_STATUS_FAIL;
  }
  if (!saved_enabled && val_rlm_disable_mec())
  {
      val_print(ACS_PRINT_ERR, " Failed to restore MEC enable state", 0);
      mec_status = ACS_STATUS_FAIL;
  }
  val_set_status(index, mec_status == ACS_STATUS_PASS ? "PASS" : "FAIL", 16);

}

uint32_t
rme_data_encryption_beyond_popa_entry(uint32_t num_pe)
{
  num_pe = 1;
  uint32_t status = ACS_STATUS_FAIL;

  status = val_initialize_test(TEST_NAME, TEST_DESC, num_pe, TEST_RULE);

  if (status != ACS_STATUS_SKIP)
      val_run_test_payload(num_pe, payload, 0);

  status = val_check_for_error(num_pe);

  val_report_status(0, "END");

  return status;
}
