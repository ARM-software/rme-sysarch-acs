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

#include "val/include/val_pe.h"
#include "val/include/val_el32.h"
#include "val/include/val_mem_interface.h"

#define TEST_NAME  "legacy_tz_rme_capability_hidden"
#define TEST_DESC  "Check LEGACY_TZ_EN hides PE RME capabilities           "
#define TEST_RULE  "RCLKXF"

#define BIT_55 55
#define BIT_52 52

/*
 * @brief  The test validates that LEGACY_TZ_EN hides PE RME capabilities.
 * 1. The bit[52:55] of ID_AA64PFR0_EL1 register is checked for PE's RME implementation.
 * 2. These fields must be unset after enabling LEGACY_TZ_EN and resetting the system.
 */

static void
payload(void)
{
  uint64_t rme_impl_pe;

  uint32_t result;
  uint32_t index = val_pe_get_index_mpid(val_pe_get_mpid());
  uint32_t phase = val_read_reset_status();
  uint64_t result_addr = val_get_rme_acs_nvm_mem() + RESET_RESULT_OFFSET;

  /* Restore the counters saved after the first initialization; count this test once. */
  if (phase == RCLKXF_TZ_EN_FLAG || phase == RCLKXF_TZ_DISABLE_FLAG)
    val_restore_global_test_data();

  /* The cleanup reset completed; restore the result saved before it. */
  if (phase == RCLKXF_TZ_DISABLE_FLAG)
  {
    result = val_mmio_read(result_addr);
    val_write_reset_status(0);
    val_set_status(index, result == ACS_STATUS_PASS ? "PASS" :
                          result == ACS_STATUS_SKIP ? "SKIP" : "FAIL", 01);
    return;
  }

  if (phase == RCLKXF_TZ_EN_FLAG)
    goto reset_done;

  if (val_prog_legacy_tz(SET))
  {
    val_print(ACS_PRINT_ERR, " Programming LEGACY_TZ_EN failed", 0);
    val_set_status(index, "FAIL", 01);
    return;
  }

  val_save_global_test_data();
  val_write_reset_status(RCLKXF_TZ_EN_FLAG);
  val_system_reset();
  val_write_reset_status(0);
  val_print(ACS_PRINT_ERR, " Enable reset returned unexpectedly", 0);
  val_set_status(index, "FAIL", 01);
  goto cleanup;

reset_done:

  /* The enable reset completed. Run the checks only in this boot. */
  /* VAL_EXTRACT_BITS(data, start_bit, end_bit) */
  rme_impl_pe = VAL_EXTRACT_BITS(val_pe_reg_read(ID_AA64PFR0_EL1), BIT_52, BIT_55);
  val_print(ACS_PRINT_DEBUG, " PE index = %d", index);
  val_print(ACS_PRINT_DEBUG, " ID_AA64PFR0_EL1.RME = 0x%lx", rme_impl_pe);

  if (rme_impl_pe) {
    val_print(ACS_PRINT_ERR, " PE %d still advertises RME after LEGACY_TZ_EN", index);
    val_set_status(index, "FAIL", 01);
  } else {
    val_set_status(index, "PASS", 01);
  }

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
  val_write_reset_status(RCLKXF_TZ_DISABLE_FLAG);
  val_system_reset();
  val_print(ACS_PRINT_ERR, " Cleanup reset returned unexpectedly", 0);
  val_set_status(index, "FAIL", 02);
  val_write_reset_status(0);

}

uint32_t
legacy_tz_rme_capability_hidden_entry(uint32_t num_pe)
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
