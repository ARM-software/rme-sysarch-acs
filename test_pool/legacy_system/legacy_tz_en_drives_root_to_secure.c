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
#include "val/include/val_interface.h"

#include "val/include/val_pe.h"
#include "val/include/val_smmu.h"
#include "val/include/val_pcie.h"
#include "val/include/val_el32.h"
#include "val/include/val_mem_interface.h"

#define TEST_NAME "legacy_tz_en_drives_root_to_secure"
#define TEST_DESC  "Check if LEGACY_TZ_EN=1, root PAS is driven to sec PAS "
#define TEST_RULE  "RHCGZN"

/*
 * @brief  The test validates that the root pas is driven to secure pas if LEGACY_TZ=1.
 * 1. Get the registers that are accessible only by root access PAS.
 * 2. Modify the access PAS by mapping the Register addresses with VAs as secure acc_pas.
 * 3. Access the VAs.
 * 4. The Secure access must succeed without a fault.
 * The payload enables LEGACY_TZ_EN and resets before these checks, then clears it and resets.
 */

/* Enable, check and disable legacy mode in this payload, resetting after each change. */
static void
payload(void)
{
  uint64_t rd_data = 0u;
  uint32_t status_fail_cnt = 0u, attr;
  uint64_t VA = 0u, PA = 0u, size, num_reg;
  ROOT_REGSTR_TABLE *root_registers_cfg;

  uint32_t result;
  uint32_t index = val_pe_get_index_mpid(val_pe_get_mpid());
  uint32_t phase = val_read_reset_status();
  uint64_t result_addr = val_get_rme_acs_nvm_mem() + RESET_RESULT_OFFSET;

  /* Restore the counters saved after the first initialization; count this test once. */
  if (phase == RHCGZN_TZ_EN_FLAG || phase == RHCGZN_TZ_DISABLE_FLAG)
    val_restore_global_test_data();

  /* The cleanup reset completed; restore the result saved before it. */
  if (phase == RHCGZN_TZ_DISABLE_FLAG)
  {
    result = val_mmio_read(result_addr);
    val_write_reset_status(0);
    val_set_status(index, result == ACS_STATUS_PASS ? "PASS" :
                          result == ACS_STATUS_SKIP ? "SKIP" : "FAIL", 01);
    return;
  }

  if (phase == RHCGZN_TZ_EN_FLAG)
    goto reset_done;

  if (val_prog_legacy_tz(SET))
  {
    val_print(ACS_PRINT_ERR, " Programming LEGACY_TZ_EN failed", 0);
    val_set_status(index, "FAIL", 01);
    return;
  }

  val_save_global_test_data();
  val_write_reset_status(RHCGZN_TZ_EN_FLAG);
  val_system_reset();
  val_write_reset_status(0);
  val_print(ACS_PRINT_ERR, " Enable reset returned unexpectedly", 0);
  val_set_status(index, "FAIL", 01);
  goto cleanup;

reset_done:

  /* The enable reset completed. Run the checks only in this boot. */
  size = val_get_min_tg();

  //Get the registers content
  root_registers_cfg = val_root_reg_info_table();
  if (!root_registers_cfg || !root_registers_cfg->num_reg)
  {
    val_print(ACS_PRINT_ERR, " No Root registers available for the check", 0);
    val_set_status(index, "FAIL", 01);
    goto cleanup;
  }
  num_reg = root_registers_cfg->num_reg;
  attr = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(NON_SHAREABLE) | PGT_ENTRY_AP_RW);
  for (uint64_t reg_cnt = 0; reg_cnt < num_reg; ++reg_cnt) {
    VA = val_get_free_va(size);
    PA = root_registers_cfg->rt_reg_info[reg_cnt].rt_reg_base_addr;

    val_print(ACS_PRINT_TEST, " Checking for the region: 0x%llx", PA);

    /* Use the register addresses as PAs to map them with secure access PAS */
    if (val_add_mmu_entry_el3(VA, PA, (attr | LOWER_ATTRS(PAS_ATTR(SECURE_PAS)))))
    {
      val_print(ACS_PRINT_ERR, "\n  Failed to add MMU entry for register 0x%llx", PA);
      status_fail_cnt++;
      continue;
    }

    shared_data->shared_data_access[0].data = 0xdeadc0de;
    shared_data->arg1 = VA;
    shared_data->access_mut = SET;
    shared_data->exception_expected = CLEAR;
    //Accessing MUT
    if (val_pe_access_mut_el3())
    {
      val_print(ACS_PRINT_ERR, " Failed to access the root register from secure PAS", 0);
      status_fail_cnt++;
      continue;
    }

    rd_data = shared_data->shared_data_access[0].data;
    if (shared_data->exception_generated == SET || rd_data == 0xdeadc0de)
    {
      val_print(ACS_PRINT_ERR, "  The exception was generated for accessing the root\
                      register from secure PAS after LEGACY_TZ_EN is True", 0);
      status_fail_cnt++;
      shared_data->exception_generated = CLEAR;
    }
  }

  if (status_fail_cnt > 0) {
      val_print(ACS_PRINT_ERR, " The accesses did not go as expected for %d times",
                  status_fail_cnt);
      val_set_status(index, "FAIL", 01);
  }
  /* PASS Otherwise*/
  else
      val_set_status(index, "PASS", 01);

cleanup:
  result = IS_TEST_PASS(val_get_status(index)) ? ACS_STATUS_PASS : ACS_STATUS_FAIL;
  if (val_prog_legacy_tz(CLEAR))
  {
    val_write_reset_status(0);
    val_print(ACS_PRINT_ERR, " Clearing LEGACY_TZ_EN failed", 0);
    val_set_status(index, "FAIL", 02);
    return;
  }

  /* Save the result separately from the cleanup reset phase. */
  val_save_global_test_data();
  val_mmio_write(result_addr, result);
  val_write_reset_status(RHCGZN_TZ_DISABLE_FLAG);
  val_system_reset();
  val_print(ACS_PRINT_ERR, " Cleanup reset returned unexpectedly", 0);
  val_set_status(index, "FAIL", 02);
  val_write_reset_status(0);

}

uint32_t
legacy_tz_en_drives_root_to_secure_entry(uint32_t num_pe)
{
  uint32_t status;

  num_pe = 1;
  status = val_initialize_test(TEST_NAME, TEST_DESC, num_pe, TEST_RULE);

  if (status != ACS_STATUS_SKIP)
    val_run_test_payload(1, payload, 0);

  /* The primary payload holds the combined result after cleanup. */
  status = val_check_for_error(1);
  val_report_status(0, "END");
  return status;
}
