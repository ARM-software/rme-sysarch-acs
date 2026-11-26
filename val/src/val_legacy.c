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

#include "include/val.h"
#include "include/val_common.h"
#include "include/val_legacy.h"

#include "include/val_interface.h"
#include "include/val_el32.h"
#include "include/val_mem_interface.h"

ROOT_REGSTR_TABLE *g_root_reg_info_table;

static uint32_t
legacy_run_if_selected(uint32_t num_pe, uint32_t status, uint32_t reset_status)
{
  uint32_t entry_status;

  if (reset_status == RKXMHF_TZ_EN_FLAG || reset_status == RKXMHF_TZ_DISABLE_FLAG)
    goto reset_done_rkxmhf;
  if (reset_status == RCLKXF_TZ_EN_FLAG || reset_status == RCLKXF_TZ_DISABLE_FLAG)
    goto reset_done_rclkxf;
  if (reset_status == RHCGZN_TZ_EN_FLAG || reset_status == RHCGZN_TZ_DISABLE_FLAG)
    goto reset_done_rhcgzn;
  if (reset_status == RKQLKN_TZ_EN_FLAG || reset_status == RKQLKN_TZ_DISABLE_FLAG)
    goto reset_done_rkqlkn;

reset_done_rkxmhf:
  entry_status = val_execute_module_tests(LEGACY_MODULE_ID,
                                    LEGACY_ENTRY_LEGACY_TZ_SUPPORT_CHECK_ENTRY - 1,
                                    LEGACY_ENTRY_LEGACY_TZ_SUPPORT_CHECK_ENTRY + 1,
                                    num_pe,
                                    ACS_STATUS_PASS);
  /* Do not start another test while this test has a pending reset. */
  reset_status = val_read_reset_status();
  if (entry_status == ACS_STATUS_ERR || reset_status == RKXMHF_TZ_EN_FLAG ||
      reset_status == RKXMHF_TZ_DISABLE_FLAG)
    return ACS_STATUS_ERR;
  status |= entry_status;

  /* Each entry owns its enable and cleanup resets. Resume it for either flag. */
reset_done_rclkxf:
  entry_status = val_execute_module_tests(LEGACY_MODULE_ID,
                                    LEGACY_ENTRY_LEGACY_TZ_RME_CAPABILITY_HIDDEN_ENTRY - 1,
                                    LEGACY_ENTRY_LEGACY_TZ_RME_CAPABILITY_HIDDEN_ENTRY + 1,
                                    num_pe,
                                    ACS_STATUS_PASS);
  /* Do not start another test while this test has a pending reset. */
  reset_status = val_read_reset_status();
  if (entry_status == ACS_STATUS_ERR || reset_status == RCLKXF_TZ_EN_FLAG ||
      reset_status == RCLKXF_TZ_DISABLE_FLAG)
    return ACS_STATUS_ERR;
  status |= entry_status;

reset_done_rhcgzn:
  entry_status = val_execute_module_tests(LEGACY_MODULE_ID,
                                    LEGACY_ENTRY_LEGACY_TZ_EN_DRIVES_ROOT_TO_SECURE_ENTRY - 1,
                                    LEGACY_ENTRY_LEGACY_TZ_EN_DRIVES_ROOT_TO_SECURE_ENTRY + 1,
                                    num_pe,
                                    ACS_STATUS_PASS);
  /* Do not start another test while this test has a pending reset. */
  reset_status = val_read_reset_status();
  if (entry_status == ACS_STATUS_ERR || reset_status == RHCGZN_TZ_EN_FLAG ||
      reset_status == RHCGZN_TZ_DISABLE_FLAG)
    return ACS_STATUS_ERR;
  status |= entry_status;

reset_done_rkqlkn:
  entry_status = val_execute_module_tests(LEGACY_MODULE_ID,
                                    LEGACY_ENTRY_LEGACY_TZ_ENABLE_RESET_CHECK_ENTRY - 1,
                                    LEGACY_ENTRY_LEGACY_TZ_ENABLE_RESET_CHECK_ENTRY + 1,
                                    num_pe,
                                    ACS_STATUS_PASS);
  /* Do not start another test while this test has a pending reset. */
  reset_status = val_read_reset_status();
  if (entry_status == ACS_STATUS_ERR || reset_status == RKQLKN_TZ_EN_FLAG ||
      reset_status == RKQLKN_TZ_DISABLE_FLAG)
    return ACS_STATUS_ERR;
  status |= entry_status;
  return status;
}

/**
  @brief   This API will execute all Legacy system related tests designated.
           1. Caller       -  Application layer.
           2. Prerequisite -  val_pe_create_info_table, val_allocate_shared_mem
  @param   num_pe - the number of PE to run these tests on.
  @return  Consolidated status of all the tests run.
**/
uint32_t
val_legacy_execute_tests(uint32_t num_pe)
{
  uint32_t status = ACS_STATUS_SKIP, reset_status;

  if (!pal_is_legacy_tz_enabled()) {
    val_print(ACS_PRINT_ALWAYS, "\n******************************************************* \n", 0);
    val_print(ACS_PRINT_ALWAYS, "\n Skipping Legacy system tests since the system doesn't \
support the feature \n", 0);
    val_print(ACS_PRINT_ALWAYS, "\n******************************************************* \n", 0);
    return ACS_STATUS_SKIP;
  }

  g_curr_module = 1 << LEGACY_MODULE_ID;

  reset_status = val_read_reset_status();

  val_print(ACS_PRINT_ALWAYS, "\n\n******************************************************* \n", 0);
  status = legacy_run_if_selected(num_pe, status, reset_status);

  return status;

}

/**
  @brief   This API will populate the ROOT_REGSTR_TABLE from PAL.
           1. Caller       -  Test.
  @param   root_registers_cfg - Pointer to the structure ROOT_REGSTR_TABLE.
  @return  NULL
**/
void val_root_register_create_info_table(uint64_t *root_registers_cfg)
{
  g_root_reg_info_table = (ROOT_REGSTR_TABLE *)root_registers_cfg;

  pal_root_register_create_info_table(g_root_reg_info_table);
}

ROOT_REGSTR_TABLE *val_root_reg_info_table(void)
{
  return g_root_reg_info_table;
}
