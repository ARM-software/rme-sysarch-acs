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
#include "val/include/val_iovirt.h"
#include "val/include/val_el32.h"
#include "val/include/val_mem_interface.h"

#define TEST_NAME "legacy_tz_enable_reset_check"
#define TEST_DESC "Check LEGACY_TZ_EN takes effect only across reset"
#define TEST_RULE "RKQLKN"

/* Check one PE and SMMU controller 0, as in the original two tests. */
static void
payload(void)
{
  uint64_t pe_rme, smmu_rme;
  uint32_t result, status;
  uint32_t index = val_pe_get_index_mpid(val_pe_get_mpid());
  uint32_t phase = val_read_reset_status();
  uint64_t result_addr = val_get_rme_acs_nvm_mem() + RESET_RESULT_OFFSET;

  if (phase == RKQLKN_TZ_EN_FLAG || phase == RKQLKN_TZ_DISABLE_FLAG)
    val_restore_global_test_data();

  /* The cleanup reset completed; restore the result saved before it. */
  if (phase == RKQLKN_TZ_DISABLE_FLAG)
  {
    result = val_mmio_read(result_addr);
    val_write_reset_status(0);
    val_set_status(index, result == ACS_STATUS_PASS ? "PASS" :
                          result == ACS_STATUS_SKIP ? "SKIP" : "FAIL", 01);
    return;
  }

  if (phase == RKQLKN_TZ_EN_FLAG)
    goto reset_done;

  if (val_smmu_get_info(SMMU_NUM_CTRL, 0) == 0 ||
      val_smmu_get_info(SMMU_CTRL_ARCH_MAJOR_REV, 0) < 3)
  {
    val_print(ACS_PRINT_WARN, " No applicable first SMMUv3 controller", 0);
    val_set_status(index, "SKIP", 01);
    return;
  }

  status = val_prog_legacy_tz(SET);
  if (status)
  {
    if (status == NOT_IMPLEMENTED)
      val_print(ACS_PRINT_ERR, " LEGACY_TZ_EN programming API is not implemented", 0);
    else
      val_print(ACS_PRINT_ERR, " Programming LEGACY_TZ_EN failed", 0);
    val_set_status(index, "FAIL", 02);
    return;
  }

  /* Without a reset, enabling the tie-off must leave RME visible. */
  pe_rme = VAL_EXTRACT_BITS(val_pe_reg_read(ID_AA64PFR0_EL1), 52, 55);
  smmu_rme = VAL_EXTRACT_BITS(val_smmu_read_cfg(SMMUv3_IDR0, 0), 30, 30);
  if (!pe_rme || !smmu_rme)
  {
    val_print(ACS_PRINT_ERR, " RME capabilities are not visible without reset", 0);
    val_set_status(index, "FAIL", 03);
    goto cleanup;
  }

  val_save_global_test_data();
  val_write_reset_status(RKQLKN_TZ_EN_FLAG);
  val_system_reset();
  val_write_reset_status(0);
  val_print(ACS_PRINT_ERR, " Enable reset returned unexpectedly", 0);
  val_set_status(index, "FAIL", 04);
  goto cleanup;

reset_done:
  /* Check the controller is still available before accessing it after reset. */
  if (val_smmu_get_info(SMMU_NUM_CTRL, 0) == 0 ||
      val_smmu_get_info(SMMU_CTRL_ARCH_MAJOR_REV, 0) < 3)
  {
    val_print(ACS_PRINT_ERR, " First SMMUv3 controller unavailable after reset", 0);
    val_set_status(index, "FAIL", 01);
    goto cleanup;
  }

  /* After the enable reset, both RME capability fields must be zero. */
  pe_rme = VAL_EXTRACT_BITS(val_pe_reg_read(ID_AA64PFR0_EL1), 52, 55);
  smmu_rme = VAL_EXTRACT_BITS(val_smmu_read_cfg(SMMUv3_IDR0, 0), 30, 30);
  if (pe_rme || smmu_rme)
  {
    val_print(ACS_PRINT_ERR, " RME capabilities remain visible after reset", 0);
    val_set_status(index, "FAIL", 05);
  }
  else
    val_set_status(index, "PASS", 01);

cleanup:
  result = IS_TEST_PASS(val_get_status(index)) ? ACS_STATUS_PASS : ACS_STATUS_FAIL;
  /* Mark cleanup pending even when the check before the first reset failed. */
  val_write_reset_status(RKQLKN_TZ_EN_FLAG);
  if (val_prog_legacy_tz(CLEAR))
  {
    val_write_reset_status(0);
    val_print(ACS_PRINT_ERR, " Clearing LEGACY_TZ_EN failed", 0);
    val_set_status(index, "FAIL", 06);
    return;
  }

  val_save_global_test_data();
  val_mmio_write(result_addr, result);
  val_write_reset_status(RKQLKN_TZ_DISABLE_FLAG);
  val_system_reset();
  val_print(ACS_PRINT_ERR, " Cleanup reset returned unexpectedly", 0);
  val_set_status(index, "FAIL", 06);
  val_write_reset_status(0);
}

uint32_t
legacy_tz_enable_reset_check_entry(uint32_t num_pe)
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
