/** @file
 * Copyright (c) 2022-2026, Arm Limited or its affiliates. All rights reserved.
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
#include "include/val_pcie.h"
#include "include/val_cxl.h"
#include "include/val_da.h"
#include "include/val_el32.h"
#include "include/val_memory.h"

#define WARN_STR_LEN 7
#define TEST_DATA_1 0xabababab
#define TEST_DATA_2 0xcdcdcdcd

PCIE_INFO_TABLE *g_pcie_info_table;
pcie_device_bdf_table *g_pcie_bdf_table;
uint32_t pcie_bdf_table_list_flag;

uint64_t
pal_get_mcfg_ptr(void);

/**
  @brief   This API reads 32-bit data from PCIe config space pointed by Bus,
           Device, Function and register offset.
           1. Caller       -  Test Suite
           2. Prerequisite -  val_pcie_create_info_table
  @param   bdf    - concatenated Bus(8-bits), device(8-bits) & function(8-bits)
  @param   offset - Register offset within a device PCIe config space
  @param   *data  - 32-bit data read from the config space

  @return  success/failure
**/
uint32_t
val_pcie_read_cfg(uint32_t bdf, uint32_t offset, uint32_t *data)
{
  uint32_t bus     = PCIE_EXTRACT_BDF_BUS(bdf);
  uint32_t dev     = PCIE_EXTRACT_BDF_DEV(bdf);
  uint32_t func    = PCIE_EXTRACT_BDF_FUNC(bdf);
  uint32_t segment = PCIE_EXTRACT_BDF_SEG(bdf);
  uint32_t cfg_addr;
  addr_t   ecam_base = 0;
  uint32_t i = 0;

  if (data == NULL)
      return PCIE_NO_MAPPING;

  *data = PCIE_UNKNOWN_RESPONSE;

  if (offset > PCIE_CFG_SIZE - sizeof(*data) || (offset & 3u) != 0u) {
      val_print(ACS_PRINT_ERR, " Invalid config read BDF: 0x%x", bdf);
      val_print(ACS_PRINT_ERR, " Config offset: 0x%x", offset);
      return PCIE_NO_MAPPING;
  }

  if ((bus >= PCIE_MAX_BUS) || (dev >= PCIE_MAX_DEV) || (func >= PCIE_MAX_FUNC)) {
     val_print(ACS_PRINT_ERR, " Invalid Bus/Dev/Func  %x", bdf);
     return PCIE_NO_MAPPING;
  }

  if (g_pcie_info_table == NULL) {
      val_print(ACS_PRINT_ERR, " Read_PCIe_CFG: PCIE info table is not created", 0);
      return PCIE_NO_MAPPING;
  }

  while (i < val_pcie_get_info(PCIE_INFO_NUM_ECAM, 0))
  {

      if ((bus >= val_pcie_get_info(PCIE_INFO_START_BUS, i)) &&
           (bus <= val_pcie_get_info(PCIE_INFO_END_BUS, i)) &&
           (segment == val_pcie_get_info(PCIE_INFO_SEGMENT, i))) {
          ecam_base = val_pcie_get_info(PCIE_INFO_ECAM, i);
          break;
      }
      i++;
  }

  if (ecam_base == 0) {
      val_print(ACS_PRINT_ERR, " Read PCIe_CFG: ECAM Base is zero for bdf %x", bdf);
      return PCIE_NO_MAPPING;
  }

  if ((ecam_base & (PCIE_CFG_SIZE - 1u)) != 0u) {
      val_print(ACS_PRINT_ERR, " Invalid ECAM base: 0x%llx", ecam_base);
      val_print(ACS_PRINT_ERR, " Config read BDF: 0x%x", bdf);
      val_print(ACS_PRINT_ERR, " Config offset: 0x%x", offset);
      return PCIE_NO_MAPPING;
  }

  /* There are 8 functions / device, 32 devices / Bus and each has a 4KB config space */
  cfg_addr = (bus * PCIE_MAX_DEV * PCIE_MAX_FUNC * 4096) +
               (dev * PCIE_MAX_FUNC * 4096) + (func * 4096);

  *data = pal_mmio_read(ecam_base + cfg_addr + offset);
  return 0;

}

/**
  @brief   Read 32bit data  from PCIe config space pointed by Bus,
           Device, Function and offset using UEFI PciIoProtocol interface
           1. Caller       -  Test Suite
           2. Prerequisite -  val_pcie_create_info_table
  @param   bdf    - concatenated Bus(8-bits), device(8-bits) & function(8-bits)
  @param   offset - Register offset within a device PCIe config space
  @param   *data - 32-bit data read from the config space

  @return success/failure
**/
uint32_t
val_pcie_io_read_cfg(uint32_t bdf, uint32_t offset, uint32_t *data)
{
    return pal_pcie_io_read_cfg(bdf, offset, data);
}

/**
  @brief   This API writes 32-bit data to PCIe config space pointed by Bus,
           Device, Function and register offset.
           1. Caller       -  Test Suite
           2. Prerequisite -  val_pcie_create_info_table
  @param   bdf    - concatenated Bus(8-bits), device(8-bits) & function(8-bits)
  @param   offset - Register offset within a device PCIe config space
  @param   data   - data to be written to the config space

  @return  None
**/
void
val_pcie_write_cfg(uint32_t bdf, uint32_t offset, uint32_t data)
{
  uint32_t bus      = PCIE_EXTRACT_BDF_BUS(bdf);
  uint32_t dev      = PCIE_EXTRACT_BDF_DEV(bdf);
  uint32_t func     = PCIE_EXTRACT_BDF_FUNC(bdf);
  uint32_t segment  = PCIE_EXTRACT_BDF_SEG(bdf);
  uint32_t cfg_addr;
  addr_t   ecam_base = 0;
  uint32_t i = 0;

  if ((bus >= PCIE_MAX_BUS) || (dev >= PCIE_MAX_DEV) || (func >= PCIE_MAX_FUNC)) {
     val_print(ACS_PRINT_ERR, " Invalid Bus/Dev/Func  %x ", bdf);
     return;
  }

  if (g_pcie_info_table == NULL) {
      val_print(ACS_PRINT_ERR, " Write PCIe_CFG: PCIE info table is not created", 0);
      return;
  }

  while (i < val_pcie_get_info(PCIE_INFO_NUM_ECAM, 0))
  {

      if ((bus >= val_pcie_get_info(PCIE_INFO_START_BUS, i)) &&
           (bus <= val_pcie_get_info(PCIE_INFO_END_BUS, i)) &&
           (segment == val_pcie_get_info(PCIE_INFO_SEGMENT, i))) {
          ecam_base = val_pcie_get_info(PCIE_INFO_ECAM, i);
          break;
      }
      i++;
  }

  if (ecam_base == 0) {
      val_print(ACS_PRINT_ERR, " Read PCIe_CFG: ECAM Base is zero ", 0);
      return;
  }

  /* There are 8 functions / device, 32 devices / Bus and each has a 4KB config space */
  cfg_addr = (bus * PCIE_MAX_DEV * PCIE_MAX_FUNC * 4096) +
               (dev * PCIE_MAX_FUNC * 4096) + (func * 4096);

  pal_mmio_write(ecam_base + cfg_addr + offset, data);
}

/**
  @brief   Write 32bit data to PCIe config space pointed by Bus,
           Device, Function and offset using UEFI PciIoProtocol interface
           1. Caller       -  Test Suite
           2. Prerequisite -  val_pcie_create_info_table
  @param   bdf    - concatenated Bus(8-bits), device(8-bits) & function(8-bits)
  @param   offset - Register offset within a device PCIe config space
  @param   data - 32-bit data write to the config space

  @return success/failure
**/
void
val_pcie_io_write_cfg(uint32_t bdf, uint32_t offset, uint32_t data)
{
    return pal_pcie_io_write_cfg(bdf, offset, data);
}

/**
    @brief   Write 32-bit data to BAR space pointed by Bus,
             Device, Function and register offset using UEFI PciIoProtocol interface.

    @param   Bdf     - BDF value for the device
    @param   address - BAR memory address
    @param   data    - 32 bit value to writw BAR address
    @return  success/failure
**/
uint32_t
val_pcie_bar_mem_write(uint32_t bdf, uint64_t offset, uint32_t data)
{
    return pal_pcie_bar_mem_write(bdf, offset, data);
}

/**
    @brief   Reads 32-bit data from BAR space pointed by Bus,
             Device, Function and register offset using UEFI PciIoProtocol interface.

    @param   Bdf     - BDF value for the device
    @param   address - BAR memory address
    @param   *data   - 32 bit value at BAR address
    @return  success/failure
**/
uint32_t
val_pcie_bar_mem_read(uint32_t bdf, uint64_t offset, uint32_t *data)
{
    return pal_pcie_bar_mem_read(bdf, offset, data);
}

/**
  @brief   This API  returns function config space addr.
           1. Caller       -  Test Suite
           2. Prerequisite -  val_pcie_create_info_table
  @param   bdf    - concatenated Bus(8-bits), device(8-bits) & function(8-bits)

  @return  function config space address
**/
uint64_t val_pcie_get_bdf_config_addr(uint32_t bdf)
{
  uint32_t bus      = PCIE_EXTRACT_BDF_BUS(bdf);
  uint32_t dev      = PCIE_EXTRACT_BDF_DEV(bdf);
  uint32_t func     = PCIE_EXTRACT_BDF_FUNC(bdf);
  uint32_t segment  = PCIE_EXTRACT_BDF_SEG(bdf);
  uint32_t cfg_addr;
  uint32_t num_ecam;
  addr_t   ecam_base = 0;
  uint32_t i = 0;

  if ((bus >= PCIE_MAX_BUS) || (dev >= PCIE_MAX_DEV) || (func >= PCIE_MAX_FUNC)) {
     val_print(ACS_PRINT_ERR, " Invalid Bus/Dev/Func  %x ", bdf);
     return 0;
  }

  if (g_pcie_info_table == NULL) {
      val_print(ACS_PRINT_ERR, " PCIe_CFG: PCIE info table is not created", 0);
      return 0;
  }

  num_ecam = val_pcie_get_info(PCIE_INFO_NUM_ECAM, 0);
  while (i < num_ecam)
  {

      if ((bus >= val_pcie_get_info(PCIE_INFO_START_BUS, i)) &&
           (bus <= val_pcie_get_info(PCIE_INFO_END_BUS, i)) &&
           (segment == val_pcie_get_info(PCIE_INFO_SEGMENT, i))) {
          ecam_base = val_pcie_get_info(PCIE_INFO_ECAM, i);
          break;
      }
      i++;
  }

  if (ecam_base == 0) {
      val_print(ACS_PRINT_ERR, " Read PCIe_CFG: ECAM Base is zero ", 0);
      return 0;
  }

  /* There are 8 functions / device, 32 devices / Bus and each has a 4KB config space */
  cfg_addr = (bus * PCIE_MAX_DEV * PCIE_MAX_FUNC * 4096) +
               (dev * PCIE_MAX_FUNC * 4096) + (func * 4096);

 return ecam_base + cfg_addr;

}

/**
  @brief  Map a PCIe function's config space so EL3 can access it as Root.

  @param  bdf         Segment/Bus/Dev/Func in PCIE_CREATE_BDF format.
  @param  cfg_va_out  Output pointer that receives the Root-accessible VA.

  @return ACS_STATUS_PASS on success, ACS_STATUS_ERR on failure.
**/
uint32_t
val_pcie_map_root_config(uint32_t bdf, uint64_t *cfg_va_out)
{
  uint64_t cfg_addr;
  uint64_t cfg_va;
  uint64_t tg;
  uint32_t attr;

  if (cfg_va_out == NULL)
    return ACS_STATUS_ERR;

  *cfg_va_out = 0u;
  tg = val_get_min_tg();
  cfg_addr = val_pcie_get_bdf_config_addr(bdf);
  if ((tg == 0u) || (cfg_addr == 0u))
    return ACS_STATUS_ERR;

  cfg_va = val_get_free_va(tg);
  if (cfg_va == 0u)
    return ACS_STATUS_ERR;

  attr = LOWER_ATTRS(PGT_ENTRY_ACCESS |
                     SHAREABLE_ATTR(OUTER_SHAREABLE) |
                     GET_ATTR_INDEX(DEV_MEM_nGnRnE) |
                     PGT_ENTRY_AP_RW |
                     PAS_ATTR(ROOT_PAS));
  if (val_add_mmu_entry_el3(cfg_va, cfg_addr, attr))
    return ACS_STATUS_ERR;

  *cfg_va_out = cfg_va;
  return ACS_STATUS_PASS;
}


/**
  @brief  This API performs the PCI enumeration

**/
void val_pcie_enumerate(void)
{
    pal_pcie_enumerate();
}

void
val_pcie_print_device_info(void)
{
  uint32_t bdf;
  uint32_t dp_type;
  uint32_t tbl_index;
  uint32_t ecam_index;
  uint64_t ecam_base;
  uint32_t ecam_start_bus;
  uint32_t ecam_end_bus;
  pcie_device_bdf_table *bdf_tbl_ptr;
  uint32_t num_rciep = 0, num_rcec = 0;
  uint32_t num_iep = 0, num_irp = 0;
  uint32_t num_ep = 0, num_rp = 0;
  uint32_t num_dp = 0, num_up = 0;
  uint32_t num_pcie_pci = 0, num_pci_pcie = 0;
  uint32_t bdf_counter;

  bdf_tbl_ptr = val_pcie_bdf_table_ptr();
  tbl_index = 0;
  ecam_index = 0;

  if (bdf_tbl_ptr->num_entries == 0)
  {
    val_print(ACS_PRINT_ERR, " PCIE_INFO: BDF Table : No Devices Found", 0);
    return;
  }

  for (tbl_index = 0; tbl_index < bdf_tbl_ptr->num_entries; tbl_index++)
  {
      bdf = bdf_tbl_ptr->device[tbl_index].bdf;
      dp_type = val_pcie_device_port_type(bdf);

      switch (dp_type)
      {
        case RCiEP:
            num_rciep++;
            break;
        case RCEC:
            num_rcec++;
            break;
        case EP:
            num_ep++;
            break;
        case RP:
            num_rp++;
            break;
        case iEP_EP:
            num_iep++;
            break;
        case iEP_RP:
            num_irp++;
            break;
        case UP:
            num_up++;
            break;
        case DP:
            num_dp++;
            break;
        case PCI_PCIE:
            num_pci_pcie++;
            break;
        case PCIE_PCI:
            num_pcie_pci++;
            break;
      }
  }

  val_print(ACS_PRINT_ALWAYS, " PCIE_INFO: Number of RCiEP           : %4d\n", num_rciep);
  val_print(ACS_PRINT_ALWAYS, " PCIE_INFO: Number of RCEC            : %4d\n", num_rcec);
  val_print(ACS_PRINT_ALWAYS, " PCIE_INFO: Number of EP              : %4d\n", num_ep);
  val_print(ACS_PRINT_ALWAYS, " PCIE_INFO: Number of RP              : %4d\n", num_rp);
  val_print(ACS_PRINT_ALWAYS, " PCIE_INFO: Number of iEP_EP          : %4d\n", num_iep);
  val_print(ACS_PRINT_ALWAYS, " PCIE_INFO: Number of iEP_RP          : %4d\n", num_irp);
  val_print(ACS_PRINT_ALWAYS, " PCIE_INFO: Number of UP of switch    : %4d\n", num_up);
  val_print(ACS_PRINT_ALWAYS, " PCIE_INFO: Number of DP of switch    : %4d\n", num_dp);
  val_print(ACS_PRINT_ALWAYS, " PCIE_INFO: Number of PCI/PCIe Bridge : %4d\n", num_pci_pcie);
  val_print(ACS_PRINT_ALWAYS, " PCIE_INFO: Number of PCIe/PCI Bridge : %4d", num_pcie_pci);

  while (ecam_index < val_pcie_get_info(PCIE_INFO_NUM_ECAM, 0))
  {
      ecam_base = val_pcie_get_info(PCIE_INFO_ECAM, ecam_index);
      ecam_start_bus = val_pcie_get_info(PCIE_INFO_START_BUS, ecam_index);
      ecam_end_bus = val_pcie_get_info(PCIE_INFO_END_BUS, ecam_index);
      tbl_index = 0;
      bdf_counter = 0;

      val_print(ACS_PRINT_INFO, " ECAM %d:", ecam_index);
      val_print(ACS_PRINT_INFO, " Base 0x%llx", ecam_base);

      while (tbl_index < bdf_tbl_ptr->num_entries)
      {
          uint32_t seg_num;
          uint32_t bus_num;
          uint32_t dev_num;
          uint32_t func_num;
          uint32_t device_id;
          uint32_t vendor_id;
          uint32_t reg_value;
          uint32_t bdf;
          uint64_t dev_ecam_base;

          bdf = bdf_tbl_ptr->device[tbl_index++].bdf;
          seg_num  = PCIE_EXTRACT_BDF_SEG(bdf);
          bus_num  = PCIE_EXTRACT_BDF_BUS(bdf);
          dev_num  = PCIE_EXTRACT_BDF_DEV(bdf);
          func_num = PCIE_EXTRACT_BDF_FUNC(bdf);

          val_pcie_read_cfg(bdf, TYPE01_VIDR, &reg_value);
          device_id = (reg_value >> TYPE01_DIDR_SHIFT) & TYPE01_DIDR_MASK;
          vendor_id = (reg_value >> TYPE01_VIDR_SHIFT) & TYPE01_VIDR_MASK;

          dev_ecam_base = val_pcie_get_ecam_base(bdf);

          if ((ecam_base == dev_ecam_base) && (bus_num >= ecam_start_bus)
              && (bus_num <= ecam_end_bus))
          {
              bdf_counter = 1;
              bdf = PCIE_CREATE_BDF(seg_num, bus_num, dev_num, func_num);
              val_print(ACS_PRINT_INFO, " BDF: 0x%x", bdf);
              val_print(ACS_PRINT_INFO, " Seg: 0x%x, ", seg_num);
              val_print(ACS_PRINT_INFO, " Bus: 0x%02x, ", bus_num);
              val_print(ACS_PRINT_INFO, " Dev: 0x%02x, ", dev_num);
              val_print(ACS_PRINT_INFO, " Func: 0x%x, ", func_num);
              val_print(ACS_PRINT_INFO, " Dev ID: 0x%04x, ", device_id);
              val_print(ACS_PRINT_INFO, " Vendor ID: 0x%04x", vendor_id);
          }
      }
      if (bdf_counter == 0)
          val_print(ACS_PRINT_INFO, " No BDF devices in ECAM region index %d", ecam_index);

      ecam_index++;
  }
}

/**
  @brief   This API will call PAL layer to fill in the PCIe information
           into the g_pcie_info_table pointer.
           1. Caller       -  Application layer.
           2. Prerequisite -  Memory allocated and passed as argument.
  @param   pcie_info_table    Memory address where PCIe Information is populated

  @return  Error if Input param is NULL
**/
void
val_pcie_create_info_table(uint64_t *pcie_info_table)
{
  if (pcie_info_table == NULL) {
      val_print(ACS_PRINT_ERR, " Input for Create Info table cannot be NULL ", 0);
      return;
  }


  g_pcie_info_table = (PCIE_INFO_TABLE *)pcie_info_table;

  pal_pcie_create_info_table(g_pcie_info_table);

  val_print(ACS_PRINT_ALWAYS,
        "\n PCIE_INFO: Number of ECAM regions    :    %lx",
        val_pcie_get_info(PCIE_INFO_NUM_ECAM, 0));

  val_pcie_enumerate();

  /* Create the list of valid Pcie Device Functions */
  if (val_pcie_create_device_bdf_table()) {
      val_print(ACS_PRINT_ERR, " Create Bdf table failed.", 0);
      return;
  }

  if (pal_pcie_check_device_list()) {
    pcie_bdf_table_list_flag = 1;
    val_print(ACS_PRINT_ERR, " Pcie device list doesn't match \
                with platform pcie device hierarchy\n", 0);
  }

  val_pcie_print_device_info();

}

/**
  @brief  Sanity checks that all Endpoints must have a Rootport

  @param  None
  @return 0 if sanity check passes, 1 if sanity check fails
**/
static uint32_t val_pcie_populate_device_rootport(void)
{
  uint32_t bdf;
  uint32_t rp_bdf;
  uint32_t tbl_index;
  pcie_device_bdf_table *bdf_tbl_ptr;

  bdf_tbl_ptr = val_pcie_bdf_table_ptr();
  tbl_index = 0;

  for (tbl_index = 0; tbl_index < bdf_tbl_ptr->num_entries; tbl_index++)
  {
      bdf = bdf_tbl_ptr->device[tbl_index].bdf;
      val_print(ACS_PRINT_DEBUG, " Dev bdf 0x%x", bdf);

      /* Checks if the BDF has RootPort */
      val_pcie_get_rootport(bdf, &rp_bdf);

      bdf_tbl_ptr->device[tbl_index].rp_bdf = rp_bdf;
      val_print(ACS_PRINT_DEBUG, " RP bdf 0x%x", rp_bdf);
  }
  return 0;
}

uint32_t
val_pcie_create_device_bdf_table()
{

  uint32_t num_ecam;
  uint32_t seg_num;
  uint32_t start_bus;
  uint32_t end_bus;
  uint32_t bus_index;
  uint32_t dev_index;
  uint32_t func_index;
  uint32_t ecam_index;
  uint32_t bdf;
  uint32_t reg_value;
  uint32_t cid_offset;
  uint32_t status;

  /* if table is already present, return success */
  if (g_pcie_bdf_table)
      return PCIE_SUCCESS;

  /* Allocate memory to store BDFs for the valid pcie device functions */
  g_pcie_bdf_table = (pcie_device_bdf_table *) pal_mem_alloc(PCIE_DEVICE_BDF_TABLE_SZ);
  if (!g_pcie_bdf_table)
  {
      val_print(ACS_PRINT_ERR, " PCIe BDF table memory allocation failed          ", 0);
      return 1;
  }

  g_pcie_bdf_table->num_entries = 0;

  num_ecam = val_pcie_get_info(PCIE_INFO_NUM_ECAM, 0);
  if (num_ecam == 0)
  {
      val_print(ACS_PRINT_ERR, " No ECAMs discovered ", 0);
      return 1;
  }

  for (ecam_index = 0; ecam_index < num_ecam; ecam_index++)
  {
      /* Derive ecam specific information */
      seg_num = val_pcie_get_info(PCIE_INFO_SEGMENT, ecam_index);
      start_bus = val_pcie_get_info(PCIE_INFO_START_BUS, ecam_index);
      end_bus = val_pcie_get_info(PCIE_INFO_END_BUS, ecam_index);

      /* Iterate over all buses, devices and functions in this ecam */
      for (bus_index = start_bus; bus_index <= end_bus; bus_index++)
      {
          for (dev_index = 0; dev_index < PCIE_MAX_DEV; dev_index++)
          {
              for (func_index = 0; func_index < PCIE_MAX_FUNC; func_index++)
              {
                  /* Form bdf using seg, bus, device, function numbers */
                  bdf = PCIE_CREATE_BDF(seg_num, bus_index, dev_index, func_index);

                  /* Probe pcie device Function with this bdf */
                  if (val_pcie_read_cfg(bdf, TYPE01_VIDR, &reg_value) == PCIE_NO_MAPPING)
                  {
                      /* Return if there is a bdf mapping issue */
                      val_print(ACS_PRINT_ERR, " BDF 0x%x mapping issue", bdf);
                      return 1;
                  }

                  /* Store the Function's BDF if there was a valid response */
                  if (reg_value != PCIE_UNKNOWN_RESPONSE)
                  {
                      /* Skip if the device is a host bridge */
                      if (val_pcie_is_host_bridge(bdf))
                          continue;

                      /* Skip if the device is a PCI legacy device */
                      if (val_pcie_find_capability(bdf, PCIE_CAP, CID_PCIECS,  &cid_offset) != PCIE_SUCCESS)
                          continue;

                      status = pal_pcie_check_device_valid(bdf);
                      if (status)
                          continue;

                      /* Enable memory access and bus master enable for all BDF's
                       * For BM systems, these bits are enabled during enumeration in PAL
                       * For linux, the driver takes care.
                      */
                      val_pcie_enable_bme(bdf);
                      val_pcie_enable_msa(bdf);

                      if (val_cxl_device_is_cxl(bdf) == ACS_STATUS_PASS)
                      {
                          if (val_cxl_component_add(bdf) == ACS_STATUS_ERR)
                          {
                              val_print(ACS_PRINT_ERR, " CXL component add failed for BDF 0x%x",
                                        bdf);
                              return 1;
                          }
                          continue;
                      }

                      if (g_pcie_bdf_table->num_entries >= PCIE_DEVICE_BDF_TABLE_CAPACITY)
                      {
                          val_print(ACS_PRINT_ERR, " PCIe BDF table capacity exceeded", 0);
                          pal_mem_free(g_pcie_bdf_table);
                          g_pcie_bdf_table = NULL;
                          return 1;
                      }
                      g_pcie_bdf_table->device[g_pcie_bdf_table->num_entries++].bdf = bdf;
                  }
              }
          }
      }
  }

  /* Sanity Check : Confirm all EP (normal, integrated) have a rootport */
  val_pcie_populate_device_rootport();

  val_print(ACS_PRINT_ALWAYS,
            "\n PCIE_INFO: Number of BDFs found      : %4d\n", g_pcie_bdf_table->num_entries);

  return 0;
}

/**
  @brief  Returns the ECAM address of the input PCIe function

  @param  bdf   - Segment/Bus/Dev/Func in PCIE_CREATE_BDF format
  @return ECAM address if success, else NULL address
**/
addr_t val_pcie_get_ecam_base(uint32_t bdf)
{

  uint8_t ecam_index;
  uint8_t sec_bus;
  uint8_t sub_bus;
  uint16_t seg_num;
  uint32_t reg_value;
  addr_t ecam_base;

  ecam_index = 0;
  sec_bus = 0;
  sub_bus = 0;
  reg_value = 0;
  ecam_base = 0;

  seg_num = PCIE_EXTRACT_BDF_SEG(bdf);

  while (ecam_index < val_pcie_get_info(PCIE_INFO_NUM_ECAM, 0))
  {
      if (seg_num == val_pcie_get_info(PCIE_INFO_SEGMENT, ecam_index))
      {
          if (val_pcie_function_header_type(bdf) == TYPE0_HEADER)
          {
              /* Return ecam_base if Type0 Header */
              ecam_base = val_pcie_get_info(PCIE_INFO_ECAM, ecam_index);
              break;
          } else {
              /* Check for Secondary/Subordinate bus if Type1 Header */
              if (val_pcie_read_cfg(bdf, TYPE1_PBN, &reg_value) != PCIE_SUCCESS)
              {
                  ecam_index++;
                  continue;
              }
              sec_bus = ((reg_value >> SECBN_SHIFT) & SECBN_MASK);
              sub_bus = ((reg_value >> SUBBN_SHIFT) & SUBBN_MASK);

              if ((sec_bus >= val_pcie_get_info(PCIE_INFO_START_BUS, ecam_index)) &&
                  (sub_bus <= val_pcie_get_info(PCIE_INFO_END_BUS, ecam_index)))
              {
                  ecam_base = val_pcie_get_info(PCIE_INFO_ECAM, ecam_index);
                  break;
              }
          }
      }

      ecam_index++;
  }

  return ecam_base;
}

void *
val_pcie_bdf_table_ptr()
{
  return g_pcie_bdf_table;
}

/**
  @brief  Free the memory allocated for the pcie_info_table
**/
void
val_pcie_free_info_table()
{
  pal_mem_free((void *)g_pcie_info_table);
}


/**
  @brief   This API is the single entry point to return all PCIe related information
           1. Caller       -  Test Suite
           2. Prerequisite -  val_pcie_create_info_table
  @param   info_type  - Type of the information to be returned
  @param   index      - The index of the Ecam region whose information is returned

  @return  64-bit data pertaining to the requested input type
**/
uint64_t
val_pcie_get_info(PCIE_INFO_e type, uint32_t index)
{

  if (g_pcie_info_table == NULL) {
      val_print(ACS_PRINT_ERR, " GET_PCIe_INFO: PCIE info table is not created ", 0);
      return 0;
  }

  if (index >= g_pcie_info_table->num_entries) {
      if (g_pcie_info_table->num_entries != 0)
          val_print(ACS_PRINT_ERR, " Invalid index %d > num of entries ", index);
      return 0;
  }

  switch (type)
  {
      case PCIE_INFO_NUM_ECAM:
          return g_pcie_info_table->num_entries;
      case PCIE_INFO_MCFG_ECAM:
          return pal_pcie_get_mcfg_ecam();
      case PCIE_INFO_ECAM:
          return g_pcie_info_table->block[index].ecam_base;
      case PCIE_INFO_START_BUS:
          return g_pcie_info_table->block[index].start_bus_num;
      case PCIE_INFO_END_BUS:
          return g_pcie_info_table->block[index].end_bus_num;
      case PCIE_INFO_SEGMENT:
          return g_pcie_info_table->block[index].segment_num;
      default:
          val_print(ACS_PRINT_ERR, " This PCIE info option not supported %d ", type);
          break;
  }

  return 0;
}

/**
  @brief   This API returns list of MSI(X) vectors for a specified device
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function
  @param   mvector  - Pointer to MSI vector's list head

  @return  number of MSI(X) vectors
**/
uint32_t
val_get_msi_vectors(uint32_t bdf, PERIPHERAL_VECTOR_LIST **mvector)
{
  return pal_get_msi_vectors(PCIE_EXTRACT_BDF_SEG(bdf),
                              PCIE_EXTRACT_BDF_BUS(bdf),
                              PCIE_EXTRACT_BDF_DEV(bdf),
                              PCIE_EXTRACT_BDF_FUNC(bdf),
                              mvector);
}

/**
  @brief   This API returns legacy interrupts routing map
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function
  @param   irq_map  - Pointer to IRQ map structure

  @return  status code
**/
uint32_t
val_pci_get_legacy_irq_map(uint32_t bdf, PERIPHERAL_IRQ_MAP *irq_map)
{
  return pal_pcie_get_legacy_irq_map(PCIE_EXTRACT_BDF_SEG(bdf),
                                      PCIE_EXTRACT_BDF_BUS(bdf),
                                      PCIE_EXTRACT_BDF_DEV(bdf),
                                      PCIE_EXTRACT_BDF_FUNC(bdf),
                                      irq_map);
}

/**
  @brief   This API checks if device is behind SMMU
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function
  @return  0 -> not present, nonzero -> present
**/
uint32_t
val_pcie_is_device_behind_smmu(uint32_t bdf)
{
  return pal_pcie_is_device_behind_smmu(PCIE_EXTRACT_BDF_SEG(bdf),
                                        PCIE_EXTRACT_BDF_BUS(bdf),
                                        PCIE_EXTRACT_BDF_DEV(bdf),
                                        PCIE_EXTRACT_BDF_FUNC(bdf));
}

/**
  @brief   This API checks if device is capable of 64-bit DMA
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function
  @return  0 -> not 64-bit DMA capable, 1 -> 64-bit DMA capable
**/
uint32_t
val_pcie_is_devicedma_64bit(uint32_t bdf)
{

  uint32_t seg  = PCIE_EXTRACT_BDF_SEG(bdf);
  uint32_t bus  = PCIE_EXTRACT_BDF_BUS(bdf);
  uint32_t dev  = PCIE_EXTRACT_BDF_DEV(bdf);
  uint32_t func = PCIE_EXTRACT_BDF_FUNC(bdf);

  return pal_pcie_is_devicedma_64bit(seg, bus, dev, func);
}

/**
  @brief   This API checks if device driver present for a pcie device
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function
  @return  0 -> not Present, 1 -> Present
**/
uint32_t
val_pcie_device_driver_present(uint32_t bdf)
{

  uint32_t seg  = PCIE_EXTRACT_BDF_SEG(bdf);
  uint32_t bus  = PCIE_EXTRACT_BDF_BUS(bdf);
  uint32_t dev  = PCIE_EXTRACT_BDF_DEV(bdf);
  uint32_t func = PCIE_EXTRACT_BDF_FUNC(bdf);

  return pal_pcie_device_driver_present(seg, bus, dev, func);
}

/**
  @brief   This API scans bridge devices and checks memory type
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function

  @return  0 -> 32-bit mem type, 1 -> 64-bit mem type
**/
uint32_t val_pcie_scan_bridge_devices_and_check_memtype(uint32_t bdf)
{
    uint32_t seg  = PCIE_EXTRACT_BDF_SEG(bdf);
    uint32_t bus  = PCIE_EXTRACT_BDF_BUS(bdf);
    uint32_t dev  = PCIE_EXTRACT_BDF_DEV(bdf);
    uint32_t func = PCIE_EXTRACT_BDF_FUNC(bdf);

    return pal_pcie_scan_bridge_devices_and_check_memtype(seg, bus, dev, func);
}

/**
  @brief   This API returns the bdf of root port
  @param   bdf             - PCIe BUS/Device/Function

  @return  status & BDF of root port
**/
uint32_t
val_pcie_get_root_port_bdf(uint32_t *bdf)
{
  uint32_t bus  = PCIE_EXTRACT_BDF_BUS(*bdf);
  uint32_t dev  = PCIE_EXTRACT_BDF_DEV(*bdf);
  uint32_t func = PCIE_EXTRACT_BDF_FUNC(*bdf);
  uint32_t seg  = PCIE_EXTRACT_BDF_SEG(*bdf);
  uint32_t status;

  status = pal_pcie_get_root_port_bdf(&seg, &bus, &dev, &func);
  if (status)
    return status;

  *bdf = PCIE_CREATE_BDF(seg, bus, dev, func);
  return 0;
}

/**
  @brief   This API returns the PCIe device type
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function
  @return  0: Normal PCIe device, 1: PCIe bridge device,
           2: PCIe Host bridge, else: INVALID
**/
uint32_t
val_pcie_get_device_type(uint32_t bdf)
{
  return pal_pcie_get_device_type(PCIE_EXTRACT_BDF_SEG(bdf),
                                  PCIE_EXTRACT_BDF_BUS(bdf),
                                  PCIE_EXTRACT_BDF_DEV(bdf),
                                  PCIE_EXTRACT_BDF_FUNC(bdf));
}

/**
  @brief   This API checks the PCIe Hierarchy P2P support
           1. Caller       -  Test Suite
  @return  1 - P2P feature not supported 0 - P2P feature supported
**/
uint32_t
val_pcie_p2p_support()
{
  return pal_pcie_p2p_support();
}

/**
  @brief   This API checks the PCIe Root port supports P2P with other RP's
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function
  @return  1 - P2P feature not supported 0 - P2P feature supported
**/
uint32_t
val_pcie_dev_p2p_support(uint32_t bdf)
{
  return pal_pcie_dev_p2p_support(PCIE_EXTRACT_BDF_SEG(bdf),
                                    PCIE_EXTRACT_BDF_BUS(bdf),
                                    PCIE_EXTRACT_BDF_DEV(bdf),
                                    PCIE_EXTRACT_BDF_FUNC(bdf));
}

/**
  @brief   This API checks the PCIe device multifunction support
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function
  @return  0 - Multifunction supported, 1 - bit clear,
           PCIE_NO_MAPPING - config header unavailable
**/
uint32_t
val_pcie_multifunction_support(uint32_t bdf)
{
  uint32_t reg_data;

  if (val_pcie_read_cfg(bdf, TYPE01_CLSR, &reg_data) != PCIE_SUCCESS ||
      reg_data == PCIE_UNKNOWN_RESPONSE)
    return PCIE_NO_MAPPING;

  reg_data = ((reg_data >> TYPE01_HTR_SHIFT) & TYPE01_HTR_MASK);

  return !((reg_data >> HTR_MFD_SHIFT) & HTR_MFD_MASK);
}

/**
  @brief   This API returns the PCIe device/port type
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function
  @return  Returns the PCIe device/port type
**/
uint32_t
val_pcie_get_pcie_type(uint32_t bdf)
{
  return pal_pcie_get_pcie_type(PCIE_EXTRACT_BDF_SEG(bdf),
                                PCIE_EXTRACT_BDF_BUS(bdf),
                                PCIE_EXTRACT_BDF_DEV(bdf),
                                PCIE_EXTRACT_BDF_FUNC(bdf));
}

/**
  @brief   This API returns PCIe device snoop bit transaction attribute
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function
  @return  0 snoop
           1 no snoop
           2 device error
**/
uint32_t
val_pcie_get_snoop_bit(uint32_t bdf)
{
  return pal_pcie_get_snoop_bit(PCIE_EXTRACT_BDF_SEG(bdf),
                                PCIE_EXTRACT_BDF_BUS(bdf),
                                PCIE_EXTRACT_BDF_DEV(bdf),
                                PCIE_EXTRACT_BDF_FUNC(bdf));
}

/**
  @brief   This API returns PCIe device DMA support
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function
  @return  0 no support
           1 support
           2 device error
**/
uint32_t
val_pcie_get_dma_support(uint32_t bdf)
{
  return pal_pcie_get_dma_support(PCIE_EXTRACT_BDF_SEG(bdf),
                                  PCIE_EXTRACT_BDF_BUS(bdf),
                                  PCIE_EXTRACT_BDF_DEV(bdf),
                                  PCIE_EXTRACT_BDF_FUNC(bdf));
}

/**
  @brief   This API returns PCIe device DMA coherency support
           1. Caller       -  Test Suite
  @param   bdf      - PCIe BUS/Device/Function
  @return  0 DMA is not coherent
           1 DMA is coherent
           2 device error
**/
uint32_t
val_pcie_get_dma_coherent(uint32_t bdf)
{
  return pal_pcie_get_dma_coherent(PCIE_EXTRACT_BDF_SEG(bdf),
                                   PCIE_EXTRACT_BDF_BUS(bdf),
                                   PCIE_EXTRACT_BDF_DEV(bdf),
                                   PCIE_EXTRACT_BDF_FUNC(bdf));
}

/**
  @brief  Increment the Dev/Bus number to the next valid value.
  @param  start_bdf - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return the new incremented BDF
**/
uint32_t
val_pcie_increment_busdev(uint32_t start_bdf)
{

  uint32_t seg = PCIE_EXTRACT_BDF_SEG(start_bdf);
  uint32_t bus = PCIE_EXTRACT_BDF_BUS(start_bdf);
  uint32_t dev = PCIE_EXTRACT_BDF_DEV(start_bdf);

  if (dev != PCIE_MAX_DEV) {
      dev++;
  } else {
      bus++;
      dev = 0;
  }

  return PCIE_CREATE_BDF(seg, bus, dev, 0);
}

/**
  @brief  Increment the segment/Bus/Dev/Bus number to the next valid value.
  @param  bdf - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return the new incremented BDF, else 0 to indicate incorrect input
**/
uint32_t
val_pcie_increment_bdf(uint32_t bdf)
{

  uint32_t seg;
  uint32_t bus;
  uint32_t dev;
  uint32_t func;
  int32_t ecam_cnt;
  uint32_t ecam_index = 0;

  seg = PCIE_EXTRACT_BDF_SEG(bdf);
  bus = PCIE_EXTRACT_BDF_BUS(bdf);
  dev = PCIE_EXTRACT_BDF_DEV(bdf);
  func = PCIE_EXTRACT_BDF_FUNC(bdf);

  /* Derive the ecam index to which sbdf belongs */
  ecam_cnt = val_pcie_get_info(PCIE_INFO_NUM_ECAM, 0);
  while (ecam_cnt--) {
      if (seg == val_pcie_get_info(PCIE_INFO_SEGMENT, ecam_cnt)) {
          ecam_index = ecam_cnt;
          break;
      }
  }

  /* Return 0 to indicate incorrect input sbdf */
  if (ecam_cnt < 0)
    return 0;

  /* Find the next Segment/Bus/Dev/Func */
  if (func < (PCIE_MAX_FUNC-1)) {
      func++;
  } else {
      func = 0;
      if (dev < (PCIE_MAX_DEV-1)) {
          dev++;
      } else {
          dev = 0;
          if (bus < val_pcie_get_info(PCIE_INFO_END_BUS, ecam_index)) {
              bus++;
          } else {
              if ((ecam_index+1) < val_pcie_get_info(PCIE_INFO_NUM_ECAM, 0)) {
                  bus = val_pcie_get_info(PCIE_INFO_START_BUS, ecam_index+1);
                  seg = val_pcie_get_info(PCIE_INFO_SEGMENT, ecam_index+1);
              } else {
                  return 0;
              }
          }
     }
  }

  return PCIE_CREATE_BDF(seg, bus, dev, func);
}

/**
    @brief   Returns the Bus, Dev, Function in the form (seg<<24 | bus<<16 | Dev <<8 | func)
    @param   class_code - is a 32bit value of format ClassCode << 16 | sub_class_code
    @param   start_bdf  - is 0     : start enumeration from Host bridge
                          is not 0 : start enumeration from the input segment, bus, dev
                          this is needed as multiple controllers with same class code are
                          potentially present in a system.
    @return  the BDF of the device matching the class code
**/
uint32_t
val_pcie_get_bdf(uint32_t class_code, uint32_t start_bdf)
{

  return pal_pcie_get_bdf_wrapper(class_code, start_bdf);
}

void *
val_pci_bdf_to_dev(uint32_t bdf)
{
  return pal_pci_bdf_to_dev(bdf);
}

void
val_pcie_read_ext_cap_word(uint32_t bdf, uint32_t ext_cap_id, uint8_t offset, uint16_t *val)
{
  pal_pcie_read_ext_cap_word(PCIE_EXTRACT_BDF_SEG(bdf),
                             PCIE_EXTRACT_BDF_BUS(bdf),
                             PCIE_EXTRACT_BDF_DEV(bdf),
                             PCIE_EXTRACT_BDF_FUNC(bdf),
                             ext_cap_id, offset, val);
}

/**
  @brief  Returns whether a PCIe Function is an on-chip peripheral or not

  @param  bdf        - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return Returns TRUE if the Function is on-chip peripheral, FALSE if it is
          not an on-chip peripheral
**/
uint32_t
val_pcie_is_onchip_peripheral(uint32_t bdf)
{
  return pal_pcie_is_onchip_peripheral(bdf);
}

/**
  @brief  Returns the type of pcie device or port for the given bdf

  @param  bdf     - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return Returns (1 << 0b1001) for RCiEP,  (1 << 0b1010) for RCEC,
                  (1 << 0b0000) for EP,     (1 << 0b0100) for RP,
                  (1 << 0b1100) for iEP_EP, (1 << 0b1011) for iEP_RP,
                  (1 << PCIECR[7:4]) for any other device type.
**/
uint32_t
val_pcie_device_port_type(uint32_t bdf)
{

  uint32_t pciecs_base;
  uint32_t reg_value;
  uint32_t dp_type;

  /* Get the PCI Express Capability structure offset and
   * use that offset to read pci express capabilities register
   */
  if (val_pcie_find_capability(bdf, PCIE_CAP, CID_PCIECS, &pciecs_base) != PCIE_SUCCESS ||
      val_pcie_read_cfg(bdf, pciecs_base + CIDR_OFFSET, &reg_value) != PCIE_SUCCESS ||
      reg_value == PCIE_UNKNOWN_RESPONSE)
      return 0;

  /* Read Device/Port bits [7:4] in Function's PCIe Capabilities register */
  dp_type = (reg_value >> ((PCIECR_OFFSET - CIDR_OFFSET)*8 +
                            PCIECR_DPT_SHIFT)) & PCIECR_DPT_MASK;
  dp_type = (1 << dp_type);

  /* Check if the device/port is an on-chip peripheral */
  if (val_pcie_is_onchip_peripheral(bdf))
  {
      if (dp_type == EP)
          dp_type = iEP_EP;
      else if (dp_type == RP)
          dp_type = iEP_RP;
  }

  /* Return device/port type */
  return dp_type;
}

/**
  @brief  Find a Function's config capability offset matching it's input parameter
          cid. cid_offset set to the matching cpability offset w.r.t. zero.

  @param  bdf        - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @param  cid        - Capability ID
  @param  cid_offset - On return, points to cid offset in Function config space
  @return PCIE_CAP_NOT_FOUND, if there was a failure in finding required capability.
          PCIE_SUCCESS, if the search was successful.
**/
uint32_t
val_pcie_find_capability(uint32_t bdf, uint32_t cid_type, uint32_t cid, uint32_t *cid_offset)
{

  uint32_t reg_value = PCIE_UNKNOWN_RESPONSE;
  uint32_t next_cap_offset;
  uint32_t ret;
  uint32_t minimum, limit, shift, mask, id_mask;
  uint32_t visited[PCIE_CFG_SIZE / 32u] = {0};

  if (cid_offset == NULL)
      return PCIE_CAP_NOT_FOUND;

  if (cid_type == PCIE_CAP) {
      ret = val_pcie_read_cfg(bdf, TYPE01_CPR, &reg_value);
      if (ret != PCIE_SUCCESS || reg_value == PCIE_UNKNOWN_RESPONSE)
          return PCIE_CAP_NOT_FOUND;
      next_cap_offset = reg_value & TYPE01_CPR_MASK;
      minimum = 0x40u;
      limit = 0x100u;
      shift = PCIE_NCPR_SHIFT;
      mask = PCIE_NCPR_MASK;
      id_mask = PCIE_CIDR_MASK;
  } else if (cid_type == PCIE_ECAP) {
      next_cap_offset = PCIE_ECAP_START;
      minimum = PCIE_ECAP_START;
      limit = PCIE_CFG_SIZE;
      shift = PCIE_ECAP_NCPR_SHIFT;
      mask = PCIE_ECAP_NCPR_MASK;
      id_mask = PCIE_ECAP_CIDR_MASK;
  } else {
      return PCIE_CAP_NOT_FOUND;
  }

  while (next_cap_offset != 0u) {
      if (next_cap_offset < minimum || next_cap_offset >= limit ||
          (next_cap_offset & 3u) != 0u)
          break;
      if (visited[next_cap_offset / 32u] & (1u << (next_cap_offset % 32u)))
          break;
      visited[next_cap_offset / 32u] |= 1u << (next_cap_offset % 32u);

      ret = val_pcie_read_cfg(bdf, next_cap_offset, &reg_value);
      if (ret != PCIE_SUCCESS || reg_value == PCIE_UNKNOWN_RESPONSE)
          break;
      if ((reg_value & id_mask) == cid) {
          *cid_offset = next_cap_offset;
          return PCIE_SUCCESS;
      }
      next_cap_offset = (reg_value >> shift) & mask;
  }

  if (next_cap_offset != 0u) {
      val_print(ACS_PRINT_ERR, " Invalid capability chain, BDF: 0x%x", bdf);
      val_print(ACS_PRINT_ERR, " Capability offset: 0x%x", next_cap_offset);
      val_print(ACS_PRINT_ERR, " Last capability header: 0x%x", reg_value);
  }
  return PCIE_CAP_NOT_FOUND;
}

/**
  @brief  Disables bus master by clearing Bus Master Enable bit in the command register.
          When BME bit is clear, it disables the ability of a Function to issue Memory
          Read/Write Requests, and the ability of a Port to forward Memory Read/Write
          Requests in the Upstream direction.

  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return None
**/
void
val_pcie_disable_bme(uint32_t bdf)
{

  uint32_t reg_value;
  uint32_t dis_mask;

  /* Clear BME bit in Command Register to disable ability to issue Memory Requests */
  val_pcie_read_cfg(bdf, TYPE01_CR, &reg_value);
  dis_mask = ~(1 << CR_BME_SHIFT);
  val_pcie_write_cfg(bdf, TYPE01_CR, reg_value & dis_mask);

}

/**
  @brief  Gets RP support of transaction forwarding.

  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return 0 if rp not involved in transaction forwarding
**/
uint32_t
val_pcie_get_rp_transaction_frwd_support(uint32_t bdf)
{
  return pal_pcie_get_rp_transaction_frwd_support(PCIE_EXTRACT_BDF_SEG(bdf),
                                                  PCIE_EXTRACT_BDF_BUS(bdf),
                                                  PCIE_EXTRACT_BDF_DEV(bdf),
                                                  PCIE_EXTRACT_BDF_FUNC(bdf));
}

/**
  @brief  Enables ability of a function to issue Memory Requests by setting Bus
          Master Enable bit in the command register.

  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return None
**/
void
val_pcie_enable_bme(uint32_t bdf)
{

  uint32_t reg_value;

  /* Set BME bit in Command Register to enable ability to issue Memory Requests */
  val_pcie_read_cfg(bdf, TYPE01_CR, &reg_value);
  val_pcie_write_cfg(bdf, TYPE01_CR, reg_value | (1 << CR_BME_SHIFT));

}

/**
  @brief  Enable Address Translation Cache in the ATS extended capability.
  @param  bdf            Segment/Bus/Dev/Func in PCIE_CREATE_BDF format
  @param  ats_cap_base   Optional output for ATS capability offset
  @param  ats_ctrl_orig  Optional output for the original ATS control value
  @return ACS_STATUS_PASS if enabled, ACS_STATUS_SKIP if ATS is absent,
          else error/failure
**/
uint32_t
val_pcie_enable_ats(uint32_t bdf,
                    uint32_t *ats_cap_base,
                    uint32_t *ats_ctrl_orig)
{
  uint32_t cap_base;
  uint32_t ctrl;
  uint32_t status;

  status = val_pcie_find_capability(bdf, PCIE_ECAP, ECID_ATS, &cap_base);
  if (status == PCIE_CAP_NOT_FOUND)
    return ACS_STATUS_SKIP;

  if (status != PCIE_SUCCESS)
    return ACS_STATUS_ERR;

  if (val_pcie_read_cfg(bdf, cap_base + ATS_CTRL, &ctrl) != PCIE_SUCCESS)
    return ACS_STATUS_ERR;

  if (ats_cap_base != NULL)
    *ats_cap_base = cap_base;

  if (ats_ctrl_orig != NULL)
    *ats_ctrl_orig = ctrl;

  val_pcie_write_cfg(bdf, cap_base + ATS_CTRL, ctrl | ATS_CACHING_EN);

  if (val_pcie_read_cfg(bdf, cap_base + ATS_CTRL, &ctrl) != PCIE_SUCCESS)
    return ACS_STATUS_ERR;

  if ((ctrl & ATS_CACHING_EN) == 0u)
    return ACS_STATUS_FAIL;

  return ACS_STATUS_PASS;
}

/**
  @brief  Disables BAR memory space access by clearring memory space enable bit
          in the command register. When MSE bit is clear, all received memory
          space accesses are caused to be handled as Unsupported Requests.

  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return None
**/
void
val_pcie_disable_msa(uint32_t bdf)
{

  uint32_t reg_value;
  uint32_t dis_mask;

  /* Clear MSE bit in Command Register to disable BAR memory space accesses */
  val_pcie_read_cfg(bdf, TYPE01_CR, &reg_value);
  dis_mask = ~(1 << CR_MSE_SHIFT);
  val_pcie_write_cfg(bdf, TYPE01_CR, reg_value & dis_mask);

}

/**
  @brief  Enables BAR memory space access by setting memory space enable bit
          in the command register. When MSE bit is Set, the Function is enabled
          to decode the address and further process Memory Space accesses.

  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return None
**/
void
val_pcie_enable_msa(uint32_t bdf)
{

  uint32_t reg_value;

  /* Enable MSE bit in Command Register to enable BAR memory space accesses */
  val_pcie_read_cfg(bdf, TYPE01_CR, &reg_value);
  val_pcie_write_cfg(bdf, TYPE01_CR, reg_value | (1 << CR_MSE_SHIFT));

}

/**
  @brief   Save a snapshot of endpoint configuration that may be lost across a reset.

  @param  endpoint_bdf PCIe identifier of the endpoint to snapshot.
  @param  cfg          Snapshot buffer to populate.

  @return ACS_STATUS_PASS on success, ACS_STATUS_ERR on failures.
**/
uint32_t
val_pcie_save_endpoint_cfg(uint32_t endpoint_bdf, PCIE_ENDPOINT_CFG *cfg)
{
  if (cfg == NULL)
    return ACS_STATUS_ERR;

  /* Clear the snapshot so a partial read can't leave stale values. */
  val_memory_set(cfg, (uint32_t)sizeof(*cfg), 0);

  if (val_pcie_read_cfg(endpoint_bdf, TYPE01_CR, &cfg->command))
    return ACS_STATUS_ERR;

  for (uint32_t idx = 0u; idx < 6u; ++idx) {
    if (val_pcie_read_cfg(endpoint_bdf, TYPE01_BAR + (idx * 4u), &cfg->bar[idx]))
      return ACS_STATUS_ERR;
  }

  cfg->valid = 1u;
  return ACS_STATUS_PASS;
}

/**
  @brief   Restore an endpoint configuration snapshot captured by val_pcie_save_endpoint_cfg.

  @param  endpoint_bdf PCIe identifier of the endpoint to restore.
  @param  cfg          Snapshot buffer previously captured.
**/
void
val_pcie_restore_endpoint_cfg(uint32_t endpoint_bdf, const PCIE_ENDPOINT_CFG *cfg)
{
  if ((cfg == NULL) || (cfg->valid == 0u))
    return;

  /*
   * A reset may clear BAR programming and command bits. Restore them so that
   * subsequent operations that rely on endpoint MMIO can run without requiring
   * a full PCI enumeration pass.
   */
  val_pcie_disable_msa(endpoint_bdf);
  val_pcie_disable_bme(endpoint_bdf);

  for (uint32_t idx = 0u; idx < 6u; ++idx)
    val_pcie_write_cfg(endpoint_bdf, TYPE01_BAR + (idx * 4u), cfg->bar[idx]);

  val_pcie_write_cfg(endpoint_bdf, TYPE01_CR, cfg->command);

  /*
   * If the endpoint is a CXL device, ensure CXL.mem is re-enabled after a reset.
   * Non-CXL devices are ignored to avoid spurious log messages.
   */
  if (val_cxl_device_is_cxl(endpoint_bdf) == ACS_STATUS_PASS)
    (void)val_cxl_enable_mem(endpoint_bdf);
}

static uint32_t
val_pcie_wait_for_device_present(uint32_t bdf)
{
  uint32_t reg;
  uint32_t retries = 200u;

  /* Poll Vendor ID until config space responds with a valid value post-reset. */
  while (retries-- != 0u) {
    if (val_pcie_read_cfg(bdf, TYPE01_VIDR, &reg) == PCIE_SUCCESS) {
      if ((reg & TYPE01_VIDR_MASK) != TYPE01_VIDR_MASK)
        return ACS_STATUS_PASS;
    }

    (void)val_time_delay_ms(10u);
  }

  return ACS_STATUS_FAIL;
}

static uint32_t
val_pcie_trigger_flr(uint32_t bdf)
{
  uint32_t pciecs_base;
  uint32_t reg;
  uint32_t retries;

  /* Use Function Level Reset when supported by the device. */
  if (val_pcie_find_capability(bdf, PCIE_CAP, CID_PCIECS, &pciecs_base) != PCIE_SUCCESS)
    return ACS_STATUS_ERR;

  if (val_pcie_read_cfg(bdf, pciecs_base + DCAPR_OFFSET, &reg))
    return ACS_STATUS_ERR;

  if (VAL_EXTRACT_BITS(reg, DCAPR_FLRC_SHIFT, DCAPR_FLRC_SHIFT) == 0u)
    return ACS_STATUS_SKIP;

  if (val_pcie_read_cfg(bdf, pciecs_base + DCTLR_OFFSET, &reg))
    return ACS_STATUS_ERR;

  val_pcie_write_cfg(bdf, pciecs_base + DCTLR_OFFSET, reg | DCTLR_FLR_SET);

  /* Poll until the FLR bit self-clears or until we time out. */
  retries = 1000u;
  while (retries-- != 0u) {
    if (val_pcie_read_cfg(bdf, pciecs_base + DCTLR_OFFSET, &reg))
      return ACS_STATUS_ERR;

    if ((reg & DCTLR_FLR_SET) == 0u)
      return ACS_STATUS_PASS;

    (void)val_time_delay_ms(1u);
  }

  return ACS_STATUS_ERR;
}

static uint32_t
val_pcie_trigger_secondary_bus_reset(uint32_t rp_bdf)
{
  uint32_t reg;

  /* Secondary Bus Reset provides a reset path when FLR is not available. */
  if (val_pcie_read_cfg(rp_bdf, TYPE1_SEC_STA, &reg))
    return ACS_STATUS_ERR;

  val_pcie_write_cfg(rp_bdf, TYPE1_SEC_STA, reg | BRIDGE_CTRL_SBR_SET);
  (void)val_time_delay_ms(100u);
  val_pcie_write_cfg(rp_bdf, TYPE1_SEC_STA, reg);
  (void)val_time_delay_ms(100u);

  return ACS_STATUS_PASS;
}

/**
  @brief   Reset an endpoint (prefer FLR, fallback to Secondary Bus Reset).

  The helper waits for config space to respond post-reset using the Vendor ID
  register as a probe.

  @param  rp_bdf       Root port BDF used for Secondary Bus Reset fallback.
  @param  endpoint_bdf Endpoint BDF to reset.

  @return ACS_STATUS_PASS on success.
          ACS_STATUS_FAIL when config space does not respond after reset.
          ACS_STATUS_ERR on failures to trigger the reset.
**/
uint32_t
val_pcie_reset_endpoint(uint32_t rp_bdf, uint32_t endpoint_bdf)
{
  uint32_t status;

  status = val_pcie_trigger_flr(endpoint_bdf);
  if (status == ACS_STATUS_SKIP)
    status = val_pcie_trigger_secondary_bus_reset(rp_bdf);

  if (status != ACS_STATUS_PASS)
    return status;

  (void)val_time_delay_ms(100u);
  return val_pcie_wait_for_device_present(endpoint_bdf);
}

/**
  @brief  Reads the BAR memory space access in the command register.

  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return 0 - Success
          1 - Failure
**/
uint32_t
val_pcie_is_msa_enabled(uint32_t bdf)
{

  uint32_t reg_value;

  /* Enable MSE bit in Command Register to enable BAR memory space accesses */
  val_pcie_read_cfg(bdf, TYPE01_CR, &reg_value);
  reg_value &= (1 << CR_MSE_SHIFT);
  if (reg_value)
      return 0;
  else
      return 1;
}

/**
  @brief  Clears unsupported request detected bit in Device Status Register

  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return None
**/
void
val_pcie_clear_urd(uint32_t bdf)
{

  uint32_t pciecs_base;
  uint32_t reg_value;

  /*
   * Get the PCI Express Capability structure offset and use that
   * offset to write 1b to clear URD bit in Device Status register
   */
  val_pcie_find_capability(bdf, PCIE_CAP, CID_PCIECS, &pciecs_base);
  val_pcie_read_cfg(bdf, pciecs_base + DCTLR_OFFSET, &reg_value);
  reg_value &= DCTLR_MASK;
  reg_value |= (1 << (DCTLR_DSR_SHIFT + DSR_URD_SHIFT));
  val_pcie_write_cfg(bdf, pciecs_base + DCTLR_OFFSET, reg_value);

}

/**
  @brief  Returns whether a PCIe Function has detected an Unsupported Request

  @param  bdf        - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return Returns TRUE if the Function has received an Unsupported Request or
          FALSE if it does not receive Unsupported Request
**/
uint32_t
val_pcie_is_urd(uint32_t bdf)
{

  uint32_t pciecs_base;
  uint32_t reg_value;

  /* Get the PCI Express Capability structure offset and
   * use that offset to read the Device Status register
   */
  val_pcie_find_capability(bdf, PCIE_CAP, CID_PCIECS, &pciecs_base);
  val_pcie_read_cfg(bdf, pciecs_base + DCTLR_OFFSET, &reg_value);

  /* Check if URD bit is set in Function's Device Control register */
  reg_value = (reg_value >> DCTLR_DSR_SHIFT) & DCTLR_DSR_MASK;
  if ((reg_value >> DSR_URD_SHIFT) & DSR_URD_MASK)
      return 1;

  /* Hasn't received UR */
  return 0;
}

/**
  @brief  Clears Error detected bit in Device Status Register

  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return None
**/
void
val_pcie_clear_device_status_error(uint32_t bdf)
{

  uint32_t pciecs_base;
  uint32_t reg_value;

  /*
   * Get the PCI Express Capability structure offset and use that
   * offset to write 1b to clear CED, NFED, FED, URD bit in Device Status register
   */
  val_pcie_find_capability(bdf, PCIE_CAP, CID_PCIECS, &pciecs_base);
  val_pcie_read_cfg(bdf, pciecs_base + DCTLR_OFFSET, &reg_value);
  reg_value = reg_value | (0xF << DCTLR_DSR_SHIFT);
  val_pcie_write_cfg(bdf, pciecs_base + DCTLR_OFFSET, reg_value);

}

/**
  @brief  Check Error detected bit in Device Status Register

  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return 1 if Error is detected, 0 if No Error
**/
uint32_t
val_pcie_is_device_status_error(uint32_t bdf)
{

  uint32_t pciecs_base;
  uint32_t reg_value;

  /*
   * Get the PCI Express Capability structure offset and use that
   * offset to check CED, NFED, FED, URD bit in Device Status register
   */
  val_pcie_find_capability(bdf, PCIE_CAP, CID_PCIECS, &pciecs_base);
  val_pcie_read_cfg(bdf, pciecs_base + DCTLR_OFFSET, &reg_value);

  if (reg_value & (0xF << DCTLR_DSR_SHIFT))
      return 1;

  return 0;
}

/**
  @brief  Clear Signaled Target Abort bit in Status/Secondary Status Register
          in Root Port
  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return None
**/
void
val_pcie_clear_sig_target_abort(uint32_t bdf)
{

  uint32_t status_val;
  uint32_t sec_status_val;

  /* Read Status Register at 0x4 Offset */
  val_pcie_read_cfg(bdf, TYPE01_CR, &status_val);
  val_pcie_write_cfg(bdf, TYPE01_CR, (status_val | (1 << SR_STA_SHIFT)));

  /* Read Secondary Status Register at 0x1C Offset */
  val_pcie_read_cfg(bdf, TYPE1_SEC_STA, &sec_status_val);
  val_pcie_write_cfg(bdf, TYPE1_SEC_STA, (sec_status_val | (1 << SSR_STA_SHIFT)));
}

/**
  @brief  Check Signaled Target Abort bit in Status/Secondary Status Register
          in Root Port
  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return 1 if STA Bit Set, 0 if Not Set
**/
uint32_t
val_pcie_is_sig_target_abort(uint32_t bdf)
{

  uint32_t status_val;
  uint32_t sec_status_val;

  /* Read Status Register at 0x4 Offset */
  val_pcie_read_cfg(bdf, TYPE01_CR, &status_val);
  /* Read Secondary Status Register at 0x1C Offset */
  val_pcie_read_cfg(bdf, TYPE1_SEC_STA, &sec_status_val);

  if (((status_val >> SR_STA_SHIFT) & SR_STA_MASK) ||
      ((sec_status_val >> SSR_STA_SHIFT) & SSR_STA_MASK))
      return 1;

  return 0;
}

/**
  @brief  Enable error reporting of the PCIe Function to the upstream
  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return None
**/
void
val_pcie_enable_eru(uint32_t bdf)
{

  uint32_t reg_value;
  uint32_t dis_mask;
  uint32_t pciecs_base;

  /* Set SERR# Enable bit in the Command Register to enable reporting
   * upstream of Non-fatal and Fatal errors detected by the Function.
   */
  val_pcie_read_cfg(bdf, TYPE01_CR, &reg_value);
  dis_mask = (1 << CR_SERRE_SHIFT);
  val_pcie_write_cfg(bdf, TYPE01_CR, reg_value | dis_mask);

  /* Enable SERR# forwarding for functions with a Type 1 configuration header. */
  if (val_pcie_function_header_type(bdf) == TYPE1_HEADER)
  {
      val_pcie_read_cfg(bdf, TYPE01_ILR, &reg_value);
      val_pcie_write_cfg(bdf, TYPE01_ILR, reg_value | BRIDGE_CTRL_SERRE_SET);
  }

  /* Get the PCI Express Capability structure offset and
   * use that offset to read the Device Control register
   */
  val_pcie_find_capability(bdf, PCIE_CAP, CID_PCIECS, &pciecs_base);
  val_pcie_read_cfg(bdf, pciecs_base + DCTLR_OFFSET, &reg_value);

  /* Set Correctable, Non-fatal, Fatal, UR Reporting Enable bits in the
   * Device Control Register to enable reporting upstream of these errors
   * detected by the Function.
   */
  dis_mask = (1 << DCTLR_CERE_SHIFT |
              1 << DCTLR_NFERE_SHIFT |
              1 << DCTLR_FERE_SHIFT |
              1 << DCTLR_URRE_SHIFT);
  val_pcie_write_cfg(bdf, pciecs_base + DCTLR_OFFSET, reg_value | dis_mask);
}

/**
  @brief  Disable error reporting of the PCIe Function to the upstream
  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return None
**/
void
val_pcie_disable_eru(uint32_t bdf)
{

  uint32_t reg_value;
  uint32_t dis_mask;
  uint32_t pciecs_base;

  /* Clear SERR# Enable bit in the Command Register to disable reporting
   * upstream of Non-fatal and Fatal errors detected by the Function.
   */
  val_pcie_read_cfg(bdf, TYPE01_CR, &reg_value);
  dis_mask = ~(1 << CR_SERRE_SHIFT);
  val_pcie_write_cfg(bdf, TYPE01_CR, reg_value & dis_mask);

  /* Disable SERR# forwarding for functions with a Type 1 configuration header. */
  if (val_pcie_function_header_type(bdf) == TYPE1_HEADER)
  {
      val_pcie_read_cfg(bdf, TYPE01_ILR, &reg_value);
      val_pcie_write_cfg(bdf, TYPE01_ILR, reg_value & ~BRIDGE_CTRL_SERRE_SET);
  }

  /* Get the PCI Express Capability structure offset and
   * use that offset to read the Device Control register
   */
  val_pcie_find_capability(bdf, PCIE_CAP, CID_PCIECS, &pciecs_base);
  val_pcie_read_cfg(bdf, pciecs_base + DCTLR_OFFSET, &reg_value);

  /* Clear Correctable, Non-fatal, Fatal, UR Reporting Enable bits in the
   * Device Control Register to disable reporting upstream of these errors
   * detected by the Function.
   */
  dis_mask = ~(1 << DCTLR_CERE_SHIFT |
               1 << DCTLR_NFERE_SHIFT |
               1 << DCTLR_FERE_SHIFT |
               1 << DCTLR_URRE_SHIFT);
  val_pcie_write_cfg(bdf, pciecs_base + DCTLR_OFFSET, reg_value & dis_mask);
}

/**
  @brief  Returns whether a device's bit-field passed the compliance check or not.
          The device under test is indicated by input bdf.

  @param  bdf           - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @param  bitfield_entry- Expected bit-field entry configuration for the comparison
  @param  dvsec_select   - selector indicating which DVSEC instance to target
  @return Return 0 for success, else 1 for failure.
**/
uint32_t val_pcie_bitfield_check(uint32_t bdf,
                                 uint64_t *bitfield_entry,
                                 VAL_DVSEC_SELECT dvsec_select)
{

  uint32_t bf_value;
  uint32_t cap_base;
  uint32_t id;
  uint32_t reg_value;
  uint32_t reg_offset;
  uint32_t temp_reg_value;
  uint32_t reg_overwrite_value;
  uint32_t alignment_byte_cnt;
  uint32_t status = PCIE_SUCCESS;

  pcie_cfgreg_bitfield_entry *bf_entry;

  bf_entry = (pcie_cfgreg_bitfield_entry *)bitfield_entry;

  /*
   * Calculate word alignment byte count and adjust
   * reg_offset to read word-aligned offsets always.
   */
  reg_offset = bf_entry->reg_offset;
  alignment_byte_cnt = (reg_offset & WORD_ALIGN_MASK);
  reg_offset = reg_offset - alignment_byte_cnt;

  switch (bf_entry->reg_type)
  {
      case HEADER:
          cap_base = 0;
          break;
      case PCIE_CAP:
          status = val_pcie_find_capability(bdf, PCIE_CAP, bf_entry->cap_id, &cap_base);
          id = bf_entry->cap_id;
          break;
      case PCIE_ECAP:
          if (bf_entry->ecap_id == ECID_DVSEC)
          {
            if (dvsec_select == VAL_DVSEC_SELECT_RMECDA)
            {
              status = val_pcie_find_cda_capability(bdf, &cap_base);
              id = RMECDA_HEAD2_DVSEC_ID;
              break;
            }
            else if (dvsec_select == VAL_DVSEC_SELECT_RMEDA)
            {
              status = val_pcie_find_da_capability(bdf, &cap_base);
              id = RMEDA_HEAD2_DVSEC_ID;
              break;
            }
          }
          return 0;
      default:
          val_print(ACS_PRINT_ERR, " Invalid reg_type : 0x%x  ", bf_entry->reg_type);
          return 1;
  }

  if (status != PCIE_SUCCESS)
  {
      val_print(ACS_PRINT_ALWAYS, "\n\t\tWARN:  PCIe Capability 0x%x", id);
      val_print(ACS_PRINT_ALWAYS, " not found for BDF 0x%x", bdf);
      val_print(ACS_PRINT_ERR, " ", 0);
      return status;
  }

  /* Derive bit-field of interest from the register value */
  val_pcie_read_cfg(bdf, cap_base + reg_offset, &reg_value);

  /* To prevent status bits are clear when write 1, just clear it firstly */
  val_pcie_write_cfg(bdf, cap_base + reg_offset, reg_value);
  val_pcie_read_cfg(bdf, cap_base + reg_offset, &reg_value);

  bf_value = (reg_value >> REG_SHIFT(alignment_byte_cnt, bf_entry->start)) &
                    REG_MASK(bf_entry->end, bf_entry->start);

  /* Check if bit-field value is proper */
  if (bf_value != bf_entry->cfg_value)
  {
      val_print(ACS_PRINT_ALWAYS, " BDF 0x%x : ", bdf);
      val_print(ACS_PRINT_ALWAYS, ": 0x%x", bf_value);
      val_print(ACS_PRINT_ALWAYS, " instead of 0x%x", bf_entry->cfg_value);
      if (!val_strncmp(bf_entry->err_str1, "WARNING", WARN_STR_LEN))
          return 0;
      return 1;
  }

  /* Check if bit-field attribute is proper */
  switch (bf_entry->attr)
  {
      case HW_INIT:
      case READ_ONLY:
      case STICKY_RO:
          /* Software must not alter these bits */
          reg_overwrite_value = reg_value ^
                                       (REG_MASK(bf_entry->end, bf_entry->start) <<
                                       REG_SHIFT(alignment_byte_cnt, bf_entry->start));
          val_pcie_write_cfg(bdf, cap_base + reg_offset, reg_overwrite_value);
          val_pcie_read_cfg(bdf, cap_base + reg_offset, &reg_overwrite_value);
          break;
      case RSVDP_RO:
          /* Software must preserve the value read to write to these bits */
          reg_overwrite_value = reg_value;
          val_pcie_write_cfg(bdf, cap_base + reg_offset, reg_overwrite_value);
          val_pcie_read_cfg(bdf, cap_base + reg_offset, &reg_overwrite_value);
          reg_overwrite_value = (reg_overwrite_value >> REG_SHIFT(alignment_byte_cnt, bf_entry->start)) &
                    REG_MASK(bf_entry->end, bf_entry->start);
          /* Software must return 0 when read */
          reg_value = 0;
          break;
      case RSVDZ_RO:
          /* Software must use 0b to write to these bits */
          reg_overwrite_value = reg_value &
                                (~(REG_MASK(bf_entry->end, bf_entry->start) <<
                                REG_SHIFT(alignment_byte_cnt, bf_entry->start)));
          val_pcie_write_cfg(bdf, cap_base + reg_offset, reg_overwrite_value);
          val_pcie_read_cfg(bdf, cap_base + reg_offset, &reg_overwrite_value);
          break;
      case READ_WRITE:
      case STICKY_RW:
          /* Software can alter these bits, toggle the required bits and write to register */
          temp_reg_value = reg_value;
          reg_overwrite_value = reg_value ^ (REG_MASK(bf_entry->end, bf_entry->start) <<
                                       REG_SHIFT(alignment_byte_cnt, bf_entry->start));
          val_pcie_write_cfg(bdf, cap_base + reg_offset, reg_overwrite_value);
          val_pcie_read_cfg(bdf, cap_base + reg_offset, &reg_value);
          /* Restore the original register value */
          val_pcie_write_cfg(bdf, cap_base + reg_offset, temp_reg_value);
          break;
      default:
          val_print(ACS_PRINT_ERR, " Invalid Attribute : 0x%x  ", bf_entry->attr);
          return 1;
  }

  if (reg_overwrite_value != reg_value)
  {
      val_print(ACS_PRINT_ALWAYS, " BDF 0x%x : ", bdf);
      val_print(ACS_PRINT_ALWAYS, bf_entry->err_str2, 0);
      val_print(ACS_PRINT_ALWAYS, ": 0x%x", reg_overwrite_value);
      val_print(ACS_PRINT_ALWAYS, " instead of 0x%x", reg_value);
      if (!val_strncmp(bf_entry->err_str2, "WARNING", WARN_STR_LEN))
          return 0;
      return 1;
  }

  /* Return pass status */
  val_print(ACS_PRINT_INFO, " BDF 0x%x : PASS", bdf);
  return 0;
}

/**
  @brief  Returns if a PCIe config register bitfields are as per rme specification.

  @param  bf_info_table - table of registers and their bit-fields for checking
  @param  dvsec_select  - selector for which Arm DVSEC instance to validate
  @return Return  0                 for success
                  ACS_STATUS_SKIP   if no checks are executed
                  <value>           number of failures.
**/
uint32_t
val_pcie_register_bitfields_check(uint64_t *bf_info_table,
                                  uint32_t num_bitfield_entries,
                                  VAL_DVSEC_SELECT dvsec_select)
{

  uint32_t bdf;
  uint16_t dp_type;
  uint32_t tbl_index;
  uint32_t num_fails;
  uint32_t num_pass;
  uint32_t index;
  uint32_t num_devices;
  uint32_t use_cxl_entries;
  pcie_cfgreg_bitfield_entry *bf_entry;
  pcie_device_bdf_table *pcie_table;
  CXL_COMPONENT_TABLE *cxl_table;

  num_fails = num_pass = tbl_index = 0;
  num_devices = 0;
  use_cxl_entries = 0;
  pcie_table = g_pcie_bdf_table;
  cxl_table = NULL;

  val_print(ACS_PRINT_INFO, " Number of bit-field entries to check %d\n",
            num_bitfield_entries);

  if (dvsec_select == VAL_DVSEC_SELECT_RMECDA)
  {
      cxl_table = val_cxl_component_table_ptr();
      if ((cxl_table == NULL) || (cxl_table->num_entries == 0))
      {
          return ACS_STATUS_SKIP;
      }
      num_devices = cxl_table->num_entries;
      use_cxl_entries = 1;
  }
  else
  {
      if ((pcie_table == NULL) || (pcie_table->num_entries == 0))
      {
          return ACS_STATUS_SKIP;
      }
      num_devices = pcie_table->num_entries;
  }

  while (tbl_index < num_devices)
  {
      if (use_cxl_entries)
          bdf = cxl_table->component[tbl_index++].bdf;
      else
          bdf = pcie_table->device[tbl_index++].bdf;

      /* Disable error reporting of this Function to the Upstream */
      val_pcie_disable_eru(bdf);

      /* Get the Function's device/port type from bdf */
      dp_type = val_pcie_device_port_type(bdf);

      /* Set variables to iterate over all bit-field entries */
      bf_entry = (pcie_cfgreg_bitfield_entry *)&(bf_info_table[0]);

      for (index = 0; index < num_bitfield_entries; index++)
      {
          /*
           * Skip this entry checking, if the Function
           * is not part of it's device/port bit mask.
           */
          if (!(dp_type & bf_entry->dev_port_bitmask))
          {
              bf_entry++;
              continue;
          }
          val_print(ACS_PRINT_TEST, " Checking BDF: 0x%x", bdf);


          /* Check for the compliance */
          if (val_pcie_bitfield_check(bdf, (void *)bf_entry, dvsec_select))
              num_fails++;
          else
              num_pass++;

          /* Adjust the pointer to next bf */
          bf_entry++;
      }
  }

  /* Return register check status */
  if (num_pass > 0 || num_fails > 0)
      return num_fails;
  else
      return ACS_STATUS_SKIP;
}

/**
  @brief  Returns the header type of the input pcie device function

  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return TYPE0_HEADER for functions with Type 0 config space header,
          TYPE1_HEADER for functions with Type 1 config space header,
*/
uint32_t
val_pcie_function_header_type(uint32_t bdf)
{

  uint32_t reg_value;

  /* Read four bytes of config space starting from cache line size register */
  val_pcie_read_cfg(bdf, TYPE01_CLSR, &reg_value);

  /* Extract header type register value */
  reg_value = ((reg_value >> TYPE01_HTR_SHIFT) & TYPE01_HTR_MASK);

  /* Header layout bits within header type register indicate the header type */
  return ((reg_value >> HTR_HL_SHIFT) & HTR_HL_MASK);
}

/**
  @brief  Returns physical address of the first MMIO Base Address Register

  @param  bdf   - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @param  base  - Output BAR address in 64-bit format; zero if no MMIO BAR is found.
  @return None.
**/
void
val_pcie_get_mmio_bar(uint32_t bdf, uint64_t *base)
{

  uint32_t index;
  uint32_t bar_low32bits;
  uint32_t bar_high32bits = 0;
  uint64_t ecam;
  uint32_t status;
  exerciser_data_t data;

  if (pal_is_bdf_exerciser(bdf))
  {
      ecam = val_pcie_get_ecam_base(bdf);
      status = pal_exerciser_get_data(EXERCISER_DATA_MMIO_SPACE, &data, bdf, ecam);
      if (status == NOT_IMPLEMENTED)
      {
          val_print(ACS_PRINT_ERR, " pal_exerciser_get_data() not implemented", 0);
      }

      /* data.bar_space.base_addr will be zero if no MMIO bar are present for the function */
      *base = (uint64_t)data.bar_space.base_addr;
      return;
  }

  index = 0;
  while (index < TYPE0_MAX_BARS)
  {
      /* Read the base address register at loop index */
      val_pcie_read_cfg(bdf, TYPE01_BAR + index * 4, &bar_low32bits);

      /* Check if the BAR is Memory Mapped IO type */
      if (((bar_low32bits >> BAR_MIT_SHIFT) & BAR_MIT_MASK) == MMIO)
      {
          /* Check if the BAR is 64-bit decodable */
          if (((bar_low32bits >> BAR_MDT_SHIFT) & BAR_MDT_MASK) == BITS_64)
          {
              /* Read the second sequential BAR at next index */
              val_pcie_read_cfg(bdf, TYPE01_BAR + (index + 1) * 4, &bar_high32bits);
          }

          /* Combine both BAR words without narrowing the output address. */
          *base = ((uint64_t)bar_high32bits << 32) |
                  (((bar_low32bits >> BAR_BASE_SHIFT) & BAR_BASE_MASK) << BAR_BASE_SHIFT);

          return;
      }

      /* Adjust index to point to next BAR */
      index++;

      /*
       * Functions that implement Type 1 configuration header are limited by two BARs.
       * Terminate the search after index reaches max Type 1 BARs. The header layout bits
       * in header type register provide the type of the configuration header.
       */
      if ((val_pcie_function_header_type(bdf) == TYPE1_HEADER) && (index == TYPE1_MAX_BARS))
          break;

  }

  /* Return zero to indicate unavailability of an MMIO BAR. */
  *base = 0;

}

/**
  @brief  Returns BDF of first found downstream Function of a pcie bridge device.
          The search is in the order of type 0 followed by type 1 functions.

  @param  bdf       - Bridge's Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @param  dsf_bdf   - Bridge's downstream function bdf in PCIE_CREATE_BDF format
  @return 0 for success, 1 for failure.
**/
uint32_t
val_pcie_get_downstream_function(uint32_t bdf, uint32_t *dsf_bdf)
{

  uint32_t index;
  uint32_t sec_bus;
  uint32_t sub_bus;
  uint32_t seg;
  uint32_t reg_value;
  uint32_t type1_bdf;
  uint32_t type1_flag;

  type1_bdf = 0;
  *dsf_bdf = 0;
  type1_flag = 0;

  /*
   * Read four bytes of config space starting from Primary Bus num
   * register and extract the Secondary and Subordinate Bus numbers
   * and the segment.
   */
  val_pcie_read_cfg(bdf, TYPE1_PBN, &reg_value);
  sec_bus = ((reg_value >> SECBN_SHIFT) & SECBN_MASK);
  sub_bus = ((reg_value >> SUBBN_SHIFT) & SUBBN_MASK);
  seg = (PCIE_EXTRACT_BDF_SEG(bdf));

  /*
   * Search for a pcie Function whose bus number is within the range of
   * target bridge's bus numbers downstream, from the value of Secondary
   * Bus number to the Subordinate Bus number, inclusive.
   *
   */
  index = 0;
  while (index < g_pcie_bdf_table->num_entries)
  {
      if (((PCIE_EXTRACT_BDF_BUS(g_pcie_bdf_table->device[index].bdf)) >= sec_bus) &&
          ((PCIE_EXTRACT_BDF_BUS(g_pcie_bdf_table->device[index].bdf)) <= sub_bus) &&
          ((PCIE_EXTRACT_BDF_SEG(g_pcie_bdf_table->device[index].bdf)) == seg))
      {
          *dsf_bdf = g_pcie_bdf_table->device[index].bdf;

          /* Return the bdf of first found type 0 function */
          if (val_pcie_function_header_type(*dsf_bdf) == TYPE0_HEADER)
              return 0;
          else if (!type1_flag)
          {
              type1_flag++;
              type1_bdf = *dsf_bdf;
          }
      }

      index++;
  }

  /* Return the bdf of first found type 1 function */
  if (type1_flag)
  {
      *dsf_bdf = type1_bdf;
      return 0;
  }

  /* Return failure */
  return 1;

}

/**
  @brief  Check whether a candidate BDF is in a bridge/root-port downstream
          bus window.

  @param  root_bdf         Bridge/root-port BDF used for segment matching.
  @param  secondary_bus    Secondary bus number of the downstream window.
  @param  subordinate_bus  Subordinate bus number of the downstream window.
  @param  candidate_bdf    BDF to test.

  @return 1 if candidate_bdf is in the same segment and downstream bus range,
          otherwise 0.
**/
uint32_t
val_pcie_is_downstream_bdf(uint32_t root_bdf,
                           uint32_t secondary_bus,
                           uint32_t subordinate_bus,
                           uint32_t candidate_bdf)
{
  uint32_t candidate_bus;

  if (PCIE_EXTRACT_BDF_SEG(candidate_bdf) != PCIE_EXTRACT_BDF_SEG(root_bdf))
    return 0u;

  candidate_bus = PCIE_EXTRACT_BDF_BUS(candidate_bdf);
  if ((candidate_bus < secondary_bus) || (candidate_bus > subordinate_bus))
    return 0u;

  return 1u;
}

/**
  @brief  Returns BDF of the upstream Root Port of a pcie device function.

  @param  bdf       - Function's Segment/Bus/Dev/Func in PCIE_CREATE_BDF format
  @param  usrp_bdf  - Upstream Rootport bdf in PCIE_CREATE_BDF format
  @return 0 for success, 1 for failure.
**/
uint32_t
val_pcie_get_rootport(uint32_t bdf, uint32_t *rp_bdf)
{

  uint32_t index;
  uint32_t seg_num;
  uint32_t sec_bus;
  uint32_t sub_bus;
  uint32_t reg_value;
  uint32_t dp_type;

  index = 0;

  dp_type = val_pcie_device_port_type(bdf);

  val_print(ACS_PRINT_DEBUG, " DP type 0x%x ", dp_type);

  /* If the device is RP or iEP_RP, set its rootport value to same */
  if ((dp_type == RP) || (dp_type == iEP_RP))
  {
      *rp_bdf = bdf;
      return 0;
  }

  /* If the device is RCiEP and RCEC, set RP as 0xff */
  if ((dp_type == RCiEP) || (dp_type == RCEC))
  {
      *rp_bdf = 0xffffffff;
      return 1;
  }

  while (index < g_pcie_bdf_table->num_entries)
  {
      *rp_bdf = g_pcie_bdf_table->device[index++].bdf;

      /*
       * Extract Secondary and Subordinate Bus numbers of the
       * upstream Root port and check if the input function's
       * bus number falls within that range.
       */
      val_pcie_read_cfg(*rp_bdf, TYPE1_PBN, &reg_value);
      seg_num = PCIE_EXTRACT_BDF_SEG(*rp_bdf);
      sec_bus = ((reg_value >> SECBN_SHIFT) & SECBN_MASK);
      sub_bus = ((reg_value >> SUBBN_SHIFT) & SUBBN_MASK);
      dp_type = val_pcie_device_port_type(*rp_bdf);

      if (((dp_type == RP) || (dp_type == iEP_RP)) &&
          (sec_bus <= PCIE_EXTRACT_BDF_BUS(bdf)) &&
          (sub_bus >= PCIE_EXTRACT_BDF_BUS(bdf)) &&
          (seg_num == PCIE_EXTRACT_BDF_SEG(bdf)))
          return 0;
  }

  /* Return failure */
  val_print(ACS_PRINT_ERR, " PCIe Hierarchy fail: RP of bdf 0x%x not found", bdf);
  *rp_bdf = 0;
  return 1;

}

uint8_t
val_pcie_parent_is_rootport(uint32_t dsf_bdf, uint32_t *rp_bdf)
{

  uint8_t dsf_bus;
  uint32_t bdf;
  uint32_t dp_type;
  uint32_t tbl_index;
  uint32_t reg_value;
  pcie_device_bdf_table *bdf_tbl_ptr;

  tbl_index = 0;
  dsf_bus = PCIE_EXTRACT_BDF_BUS(dsf_bdf);
  bdf_tbl_ptr = val_pcie_bdf_table_ptr();

  while (tbl_index < bdf_tbl_ptr->num_entries)
  {
      bdf = bdf_tbl_ptr->device[tbl_index++].bdf;
      dp_type = val_pcie_device_port_type(bdf);

      /* Check if this table entry is a Root Port */
      if ((dp_type == RP) || (dp_type == iEP_RP))
      {
         /* Check if device is a direct child of this root port */
          val_pcie_read_cfg(bdf, TYPE1_PBN, &reg_value);
          if ((dsf_bus == ((reg_value >> SECBN_SHIFT) & SECBN_MASK)) &&
              (dsf_bus <= ((reg_value >> SUBBN_SHIFT) & SUBBN_MASK)))
          {
              *rp_bdf = bdf;
              return 0;
          }
      }
  }

  return 1;
}

/**
  @brief  Check if BDF is PCIe Host Bridge.

  @param  bdf - Function's Segment/Bus/Dev/Func in PCIE_CREATE_BDF format
  @return 0 If not a Host Bridge, 1 If it's a Host Bridge.
**/
uint8_t
val_pcie_is_host_bridge(uint32_t bdf)
{
  uint32_t  reg_value;

  val_pcie_read_cfg(bdf, TYPE01_RIDR, &reg_value);
  if ((HB_BASE_CLASS == ((reg_value >> CC_BASE_SHIFT) & CC_BASE_MASK)) &&
      (HB_SUB_CLASS == ((reg_value >> CC_SUB_SHIFT) & CC_SUB_MASK)))
    return 1;

  return 0;
}

/**
  @brief  Returns whether a PCIe Function has an Address Translation Cache

  @param  bdf        - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return Returns 0  - if Function doesn't have Addr Translation Cache else 1.
**/
uint32_t
val_pcie_is_cache_present(uint32_t bdf)
{
  return pal_pcie_is_cache_present(PCIE_EXTRACT_BDF_SEG(bdf),
                                   PCIE_EXTRACT_BDF_BUS(bdf),
                                   PCIE_EXTRACT_BDF_DEV(bdf),
                                   PCIE_EXTRACT_BDF_FUNC(bdf));
}

/**
  @brief  Read the Root Port ID (Port Number) for the given PCIe function.

  @param  bdf       - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @param  port_id   - Output pointer that receives the Root Port ID.

  @return PCIE_SUCCESS on success, otherwise an error code.
**/
uint32_t
val_pcie_get_root_port_id(uint32_t bdf, uint32_t *port_id)
{
  uint32_t pcie_cap_offset;
  uint32_t lnkcap;
  uint32_t status;

  if (port_id == NULL)
    return ACS_STATUS_ERR;

  status = val_pcie_find_capability(bdf, PCIE_CAP, CID_PCIECS, &pcie_cap_offset);
  if (status != PCIE_SUCCESS)
    return status;

  status = val_pcie_read_cfg(bdf, pcie_cap_offset + LCAPR_OFFSET, &lnkcap);
  if (status != PCIE_SUCCESS)
    return status;

  *port_id = (lnkcap >> LCAPR_PN_SHIFT) & LCAPR_PN_MASK;
  return PCIE_SUCCESS;
}

/**
  @brief  Returns data link layer link active status of the given PCIe function

  @param  bdf        - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return Returns PCIE_DLL_LINK_STATUS_NOT_ACTIVE    - If the Link status is not active.
                  PCIE_DLL_LINK_STATUS_ACTIVE        - If the Link status is active.
                  PCIE_DLL_LINK_ACTIVE_NOT_SUPPORTED - If the Link status is not supported
**/
uint32_t
val_pcie_data_link_layer_status(uint32_t bdf)
{
   uint32_t pciecs_base;
   uint32_t data_link_report;
   uint32_t dll_status;

   /* Obtain the Data Link Layer Link Active Reporting Capable to check if the
    * link status can be polled.
    */
   val_pcie_find_capability(bdf, PCIE_CAP, CID_PCIECS, &pciecs_base);
   val_pcie_read_cfg(bdf, pciecs_base + LCAPR_OFFSET, &data_link_report);
   data_link_report = (data_link_report & LCAPR_DLLLARC_MASK) >> LCAPR_DLLLARC_SHIFT;

   /* If  Data Link Layer Link Active Reporting is supported, the check the
    * status of Data Link Layer Link Active.
    */
   if (data_link_report)
   {
       val_pcie_find_capability(bdf, PCIE_CAP, CID_PCIECS, &pciecs_base);
       val_pcie_read_cfg(bdf, pciecs_base + LCTRLR_OFFSET, &dll_status);
       dll_status = (dll_status & LSTAT_DLLLA_MASK) >> LSTAT_DLLLA_SHIFT;
       return dll_status;
   }

   return PCIE_DLL_LINK_ACTIVE_NOT_SUPPORTED;
}

/**
  @brief  Returns whether a PCIe Function has detected an Interrupt request

  @param  bdf        - Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
  @return Returns 1 - if the Function has received an Interrupt Request or
                  0 - if it does not detect Interrupt request
**/
uint32_t
val_pcie_check_interrupt_status(uint32_t bdf)
{

  uint32_t reg_value;

  val_pcie_read_cfg(bdf, TYPE01_CR, &reg_value);
  reg_value = (reg_value >> SR_IS_SHIFT) & SR_IS_MASK;

  return reg_value;
}

uint32_t
val_pcie_get_max_pasid_width(uint32_t bdf, uint32_t *max_pasid_width)
{
  uint32_t status;
  uint32_t pciecs_base;

  status = val_pcie_find_capability(bdf, PCIE_ECAP, ECID_PASID, &pciecs_base);
  if (status)
      return status;

  val_pcie_read_cfg(bdf, pciecs_base + PASID_CAPABILITY_OFFSET, max_pasid_width);
  *max_pasid_width = (*max_pasid_width & MAX_PASID_MASK) >> MAX_PASID_SHIFT;

  return 0;
}

/**
  @brief  Returns the ECAM address of the input PCIe function

  @param  bdf   - Segment/Bus/Dev/Func in PCIE_CREATE_BDF format
  @return 0 - success, 1 - failure
**/
uint32_t val_pcie_get_ecam_index(uint32_t bdf, uint32_t *ecam_index)
{

  uint8_t sec_bus;
  uint8_t sub_bus;
  uint16_t seg_num;
  uint32_t reg_value;
  uint32_t bus_num;
  uint32_t index = 0;

  if (ecam_index == NULL)
      return 1;

  *ecam_index = ACS_INVALID_INDEX;
  sec_bus = 0;
  sub_bus = 0;
  reg_value = 0;

  seg_num = PCIE_EXTRACT_BDF_SEG(bdf);
  bus_num = PCIE_EXTRACT_BDF_BUS(bdf);

  while (index < val_pcie_get_info(PCIE_INFO_NUM_ECAM, 0))
  {
      if (seg_num == val_pcie_get_info(PCIE_INFO_SEGMENT, index) &&
         (bus_num >= val_pcie_get_info(PCIE_INFO_START_BUS, index)) &&
         (bus_num <= val_pcie_get_info(PCIE_INFO_END_BUS, index)))
      {
          if (val_pcie_function_header_type(bdf) == TYPE0_HEADER)
          {
              /* Return ecam index if Type0 Header */
              *ecam_index = index;
              return 0;
          } else {
              /* Check for Secondary/Subordinate bus if Type1 Header */
              if (val_pcie_read_cfg(bdf, TYPE1_PBN, &reg_value) != PCIE_SUCCESS)
              {
                  index++;
                  continue;
              }
              sec_bus = ((reg_value >> SECBN_SHIFT) & SECBN_MASK);
              sub_bus = ((reg_value >> SUBBN_SHIFT) & SUBBN_MASK);

              if ((sec_bus >= val_pcie_get_info(PCIE_INFO_START_BUS, index)) &&
                  (sub_bus <= val_pcie_get_info(PCIE_INFO_END_BUS, index)))
              {
                    *ecam_index = index;
                    return 0;
              }
          }
      }

      index++;
  }

  return 1;
}

/**
  @brief  Returns the memory offset that can be
          accessed from the BAR base and is within
          BAR limit value

  @param  type
  @return memory offset

**/
uint32_t val_pcie_mem_get_offset(uint32_t type)
{
  return pal_pcie_mem_get_offset(type);
}

/**
  @brief  Locate a PCIe Designated Vendor-Specific Extended Capability (DVSEC)
          that matches the supplied vendor and DVSEC identifiers.

  @param  bdf        Segment/Bus/Dev/Func encoded via PCIE_CREATE_BDF.
  @param  vendor_id  DVSEC vendor identifier to match.
  @param  dvsec_id   DVSEC ID to match within the vendor namespace.
  @param  offset_out Output pointer that receives the DVSEC offset on success.

  @return PCIE_SUCCESS       Capability located successfully.
          PCIE_CAP_NOT_FOUND Capability absent or on access failure.
**/
uint32_t
val_pcie_find_vendor_dvsec(uint32_t bdf,
                           uint16_t vendor_id,
                           uint16_t dvsec_id,
                           uint32_t *offset_out)
{
  uint32_t next_cap_offset = PCIE_ECAP_START;
  uint32_t prev_cap_offset = PCIE_UNKNOWN_RESPONSE;
  uint32_t reg_value;

  if (offset_out == NULL)
    return PCIE_CAP_NOT_FOUND;

  /* Search the PCIe extended configuration space */
  while (next_cap_offset)
  {
    if (next_cap_offset == prev_cap_offset)
      break;

    prev_cap_offset = next_cap_offset;

    if (val_pcie_read_cfg(bdf, next_cap_offset, &reg_value))
      return PCIE_CAP_NOT_FOUND;

    if ((reg_value & PCIE_ECAP_CIDR_MASK) == ECID_DVSEC)
    {
      uint32_t header1;
      uint32_t header2;

      if (val_pcie_read_cfg(bdf, next_cap_offset + PCIE_DVSEC_HDR1_OFFSET, &header1) ||
          val_pcie_read_cfg(bdf, next_cap_offset + PCIE_DVSEC_HDR2_OFFSET, &header2))
        return PCIE_CAP_NOT_FOUND;

      if (((uint16_t)(header1 & DVSEC_VID_MASK) == vendor_id) &&
          ((uint16_t)(header2 & DVSEC_ID_MASK) == dvsec_id))
      {
        *offset_out = next_cap_offset;
        return PCIE_SUCCESS;
      }
    }

    next_cap_offset = ((reg_value >> PCIE_ECAP_NCPR_SHIFT) & PCIE_ECAP_NCPR_MASK);
  }

  /* The capability was not found */
  return PCIE_CAP_NOT_FOUND;
}

/**
 * @brief  Returns the Function's config capability offset for the RME-DA DVSEC.
 *
 * @param  bdf        Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
 * @param  cid_offset Output pointer that receives the capability offset
 *
 * @return PCIE_CAP_NOT_FOUND if the RME-DA DVSEC is absent
 *         PCIE_SUCCESS       on success.
**/
uint32_t
val_pcie_find_da_capability(uint32_t bdf, uint32_t *cid_offset)
{
  return val_pcie_find_vendor_dvsec(bdf,
                                    ARM_RME_VENDOR_ID,
                                    RMEDA_HEAD2_DVSEC_ID,
                                    cid_offset);
}

/**
 * @brief  Returns the Function's config capability offset for the RME-CDA DVSEC.
 *
 * @param  bdf        Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
 * @param  cid_offset Output pointer that receives the capability offset
 *
 * @return PCIE_CAP_NOT_FOUND if the RME-CDA DVSEC is absent
 *         PCIE_SUCCESS       on success.
**/
uint32_t
val_pcie_find_cda_capability(uint32_t bdf, uint32_t *cid_offset)
{
  return val_pcie_find_vendor_dvsec(bdf,
                                    ARM_RME_VENDOR_ID,
                                    RMECDA_HEAD2_DVSEC_ID,
                                    cid_offset);
}

/**
 * @brief  Read the RMECDA_CTL1 register for a PCIe Function.
 *
 * @param  bdf    Segment/Bus/Dev/Func in the format of PCIE_CREATE_BDF
 * @param  value  Output pointer that receives the RMECDA_CTL1 register value.
 *
 * @return PCIE_SUCCESS on success, otherwise an error code.
**/
uint32_t
val_pcie_read_rmecda_ctl1(uint32_t bdf, uint32_t *value)
{
  uint32_t rmecda_offset;
  uint32_t status;

  if (value == NULL)
    return ACS_STATUS_ERR;

  status = val_pcie_find_cda_capability(bdf, &rmecda_offset);
  if (status != PCIE_SUCCESS)
    return status;

  return val_pcie_read_cfg(bdf, rmecda_offset + RMECDA_CTL1_OFFSET, value);
}

/**
  @brief  Set and verify the TDISP_en bit in DA DVSEC of the input PCIe function
  @param  bdf   - Segment/Bus/Dev/Func in PCIE_CREATE_BDF format
  @return 0 - success, 1 - failure
**/
uint32_t val_pcie_enable_tdisp(uint32_t bdf)
{
  uint64_t va;
  uint64_t cfg_addr;
  uint64_t tg, reg_pa;
  uint64_t attr;
  uint32_t cap_base, reg_value;
  uint32_t reg_offset;
  uint32_t status;
  uint32_t write_value;

  status = val_pcie_find_vendor_dvsec(bdf, ARM_RME_VENDOR_ID, RMECDA_HEAD2_DVSEC_ID, &cap_base);
  if (status == PCIE_SUCCESS)
  {
    reg_offset = RMECDA_CTL1_OFFSET;
  }
  else if (status == PCIE_CAP_NOT_FOUND)
  {
    if (val_pcie_find_da_capability(bdf, &cap_base) != PCIE_SUCCESS)
    {
      val_print(ACS_PRINT_INFO, " PCIe DVSEC Capability not presentfor BDF: 0x%x ", bdf);
      return 1;
    }
    reg_offset = RMEDA_CTL1;
  }
  else
  {
    val_print(ACS_PRINT_ERR, " Failed to read DVSEC headers for BDF: 0x%x", bdf);
    return 1;
  }

  tg = val_get_min_tg();
  if (!tg || (tg & (tg - 1u)))
    return 1;

  va = val_get_free_va(tg);
  cfg_addr = val_pcie_get_bdf_config_addr(bdf);

  if (!cfg_addr || !va || (va & (tg - 1u)))
    return 1;

  if (val_pcie_read_cfg(bdf, cap_base + reg_offset, &reg_value) != PCIE_SUCCESS ||
      reg_value == PCIE_UNKNOWN_RESPONSE)
    return 1;

  write_value = reg_value | 0x1u;
  attr = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE)
                  | GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW);

  /* A PCIe function's 4KB configuration space can start partway through a page. */
  reg_pa = cfg_addr + cap_base + reg_offset;
  if (val_add_mmu_entry_el3(va, reg_pa & ~(tg - 1u),
                           (attr | LOWER_ATTRS(PAS_ATTR(ROOT_PAS)))))
  {
    val_print(ACS_PRINT_ERR, " MMU mapping failed for cfg_addr: 0x%llx", cfg_addr);
    return 1;
  }
  shared_data->num_access = 1;
  shared_data->shared_data_access[0].addr = va + (reg_pa & (tg - 1u));
  shared_data->shared_data_access[0].access_type = WRITE_DATA;
  shared_data->shared_data_access[0].data = write_value;
  if (val_pe_access_mut_el3())
  {
    val_print(ACS_PRINT_ERR, " MUT Access failed", 0);
    return 1;
  }
  if (val_pcie_read_cfg(bdf, cap_base + reg_offset, &reg_value) != PCIE_SUCCESS ||
      reg_value == PCIE_UNKNOWN_RESPONSE || !(reg_value & 0x1u))
  {
    val_print(ACS_PRINT_ERR, " TDISP enable readback failed for BDF: 0x%x", bdf);
    return 1;
  }

  return 0;
}

/**
  @brief  Clear and verify the TDISP_en bit in DA DVSEC of the input PCIe function
  @param  bdf   - Segment/Bus/Dev/Func in PCIE_CREATE_BDF format
  @return 0 - success, 1 - failure
**/
uint32_t val_pcie_disable_tdisp(uint32_t bdf)
{
  uint64_t va;
  uint64_t cfg_addr;
  uint64_t tg, reg_pa;
  uint64_t attr;
  uint32_t cap_base, reg_value;
  uint32_t reg_offset;
  uint32_t status;
  uint32_t write_value;

  status = val_pcie_find_vendor_dvsec(bdf, ARM_RME_VENDOR_ID, RMECDA_HEAD2_DVSEC_ID, &cap_base);
  if (status == PCIE_SUCCESS)
  {
    reg_offset = RMECDA_CTL1_OFFSET;
  }
  else if (status == PCIE_CAP_NOT_FOUND)
  {
    if (val_pcie_find_da_capability(bdf, &cap_base) != PCIE_SUCCESS)
    {
       val_print(ACS_PRINT_INFO, " PCIe DVSEC Capability not presentfor BDF: 0x%x ", bdf);
       return 1;
    }
    reg_offset = RMEDA_CTL1;
  }
  else
  {
    val_print(ACS_PRINT_ERR, " Failed to read DVSEC headers for BDF: 0x%x", bdf);
    return 1;
  }

  tg = val_get_min_tg();
  if (!tg || (tg & (tg - 1u)))
    return 1;

  va = val_get_free_va(tg);
  cfg_addr = val_pcie_get_bdf_config_addr(bdf);

  if (!cfg_addr || !va || (va & (tg - 1u)))
    return 1;

  if (val_pcie_read_cfg(bdf, cap_base + reg_offset, &reg_value) != PCIE_SUCCESS ||
      reg_value == PCIE_UNKNOWN_RESPONSE)
    return 1;

  write_value = reg_value & ~0x1u;
  attr = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE)
                  | GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW);

  /* A PCIe function's 4KB configuration space can start partway through a page. */
  reg_pa = cfg_addr + cap_base + reg_offset;
  if (val_add_mmu_entry_el3(va, reg_pa & ~(tg - 1u),
                           (attr | LOWER_ATTRS(PAS_ATTR(ROOT_PAS)))))
  {
    val_print(ACS_PRINT_ERR, " MMU mapping failed for cfg_addr: 0x%llx", cfg_addr);
    return 1;
  }
  shared_data->num_access = 1;
  shared_data->shared_data_access[0].addr = va + (reg_pa & (tg - 1u));
  shared_data->shared_data_access[0].access_type = WRITE_DATA;
  shared_data->shared_data_access[0].data = write_value;
  if (val_pe_access_mut_el3())
  {
    val_print(ACS_PRINT_ERR, " MUT Access failed for 0x%llx", (va + (reg_pa & (tg - 1u))));
    return 1;
  }

  if (val_pcie_read_cfg(bdf, cap_base + reg_offset, &reg_value) != PCIE_SUCCESS ||
      reg_value == PCIE_UNKNOWN_RESPONSE || (reg_value & 0x1u))
  {
    val_print(ACS_PRINT_ERR, " TDISP disable readback failed for BDF: 0x%x", bdf);
    return 1;
  }

  return 0;
}

/* Write one configuration DWORD using the requested PAS.
 * The caller sets the configuration page GPI to allow access.
 */
static uint32_t
val_pcie_write_cfg_by_pas(uint32_t bdf, uint32_t offset, uint32_t data, uint64_t pas)
{
  /* Separate virtual mappings give the same physical page different Access PAS values. */
  static uint64_t cached_va[4], cached_pa[4], cached_tg[4];
  uint64_t cfg_addr = val_pcie_get_bdf_config_addr(bdf);
  uint64_t tg = val_get_min_tg();
  uint64_t attr, va, page_pa;

  /* Validate the configuration address, page size and DWORD offset. */
  if (!cfg_addr || tg < PCIE_CFG_SIZE || (tg & (tg - 1u)) ||
      !shared_data || pas > REALM_PAS ||
      offset > PCIE_CFG_SIZE - sizeof(uint32_t) || (offset & WORD_ALIGN_MASK))
      return 1;

  /* Reuse the mapping for this PAS when the physical page and page size match. */
  page_pa = cfg_addr & ~(tg - 1u);
  va = cached_va[pas];
  if (!va || cached_pa[pas] != page_pa || cached_tg[pas] != tg)
  {
      /* A different page gets a fresh VA; the previous mapping stays unchanged. */
      va = val_get_free_va(tg);
      if (!va || (va & (tg - 1u)))
          return 1;
      attr = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE) |
                         GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW | PAS_ATTR(pas));
      if (val_add_mmu_entry_el3(va, page_pa, attr))
          return 1;
      cached_va[pas] = va;
      cached_pa[pas] = page_pa;
      cached_tg[pas] = tg;
  }

  /* Write the DWORD through the PAS-specific virtual address. */
  shared_data->num_access = 1;
  shared_data->shared_data_access[0].addr = va + (cfg_addr & (tg - 1u)) + offset;
  shared_data->shared_data_access[0].access_type = WRITE_DATA;
  shared_data->shared_data_access[0].data = data;
  return val_pe_access_mut_el3();
}

/*
 * Check the stream state and SEL_STR_LOCK after an NS/S configuration write.

 * Capture write-detect state before restoring the original configuration through Root PAS.
 * The caller saves/restores the ECAM GPI, allows PAS accesses and sets SEL_STR_LOCK.
 */
uint32_t val_pcie_write_detect_bitfield_check(uint32_t bdf, uint64_t *bitfield_entry,
                                              uint32_t ide_sel_str_cnt, uint64_t access_pas)
{

  uint32_t cap_base;
  uint32_t reg_value;
  uint32_t reg_offset;
  uint32_t temp_reg_value;
  uint32_t alignment_byte_cnt;
  uint32_t status = PCIE_SUCCESS;
  uint32_t da_cap_base;
  uint32_t lock_value;
  uint32_t stream_state;

  pcie_cfgreg_bitfield_entry *bf_entry;

  /* Validate the table entry, selected stream and requested Access PAS. */
  if (!bitfield_entry || !ide_sel_str_cnt || ide_sel_str_cnt > 32u ||
      (access_pas != NONSECURE_PAS && access_pas != SECURE_PAS))
      return 1;
  bf_entry = (pcie_cfgreg_bitfield_entry *)bitfield_entry;
  if (bf_entry->attr != WRITE_DETECT || bf_entry->start > bf_entry->end || bf_entry->end > 31u)
      return 1;

  /* Align the register offset; include its byte displacement when locating the field. */
  reg_offset = bf_entry->reg_offset;
  alignment_byte_cnt = (reg_offset & WORD_ALIGN_MASK);
  reg_offset = reg_offset - alignment_byte_cnt;
  if (bf_entry->end + alignment_byte_cnt * BITS_IN_BYTE > 31u)
      return 1;

  switch (bf_entry->reg_type)
  {
      case HEADER:
          cap_base = 0;
          break;
      case PCIE_CAP:
          status = val_pcie_find_capability(bdf, PCIE_CAP, bf_entry->cap_id, &cap_base);
          break;
      case PCIE_ECAP:
          if (bf_entry->ecap_id == ECID_DVSEC)
          {
            status = val_pcie_find_da_capability(bdf, &cap_base);
            break;
          }
          status = val_pcie_find_capability(bdf, PCIE_ECAP, bf_entry->ecap_id, &cap_base);
          break;
      default:
          val_print(ACS_PRINT_ERR, " Invalid reg_type : 0x%x  ", bf_entry->reg_type);
          return 1;
  }

  if (status != PCIE_SUCCESS)
      return status;

  if (val_pcie_read_cfg(bdf, cap_base + reg_offset, &reg_value) != PCIE_SUCCESS ||
      reg_value == PCIE_UNKNOWN_RESPONSE)
      return 1;

  /* Require the caller's selected stream to be Secure and locked before the write. */
  if (val_pcie_find_da_capability(bdf, &da_cap_base) ||
      val_get_sel_str_status(bdf, ide_sel_str_cnt, &stream_state) ||
      stream_state != STREAM_STATE_SECURE ||
      val_pcie_read_cfg(bdf, da_cap_base + RMEDA_CTL2, &lock_value) ||
      !(lock_value & (1u << (ide_sel_str_cnt - 1u))))
      return 1;

  /* XOR the table bits and write the aligned DWORD. */
  temp_reg_value = reg_value;
  reg_value ^= REG_MASK(bf_entry->end, bf_entry->start) <<
               REG_SHIFT(alignment_byte_cnt, bf_entry->start);
  /* Write zeros to adjacent RW1C Status bits so neither write clears them. */
  if ((bf_entry->reg_type == HEADER && reg_offset == TYPE01_CR) ||
      (bf_entry->reg_type == PCIE_CAP && bf_entry->cap_id == CID_PCIECS &&
       reg_offset == DCTLR_OFFSET))
  {
      reg_value &= 0xFFFFu;
      temp_reg_value &= 0xFFFFu;
  }
  status = val_pcie_write_cfg_by_pas(bdf, cap_base + reg_offset,
                                     reg_value, access_pas);
  /* Capture the write's effect before restoring the original DWORD through Root PAS. */
  status |= val_get_sel_str_status(bdf, ide_sel_str_cnt, &stream_state);
  status |= val_pcie_read_cfg(bdf, da_cap_base + RMEDA_CTL2, &lock_value);
  if (val_pcie_write_cfg_by_pas(bdf, cap_base + reg_offset,
                                temp_reg_value, ROOT_PAS))
      return ACS_STATUS_ERR;

  /* Report access errors before checking the captured stream and lock state. */
  if (status)
      return 1;

  /* Check only the selected stream's lock bit, not the entire RMEDA_CTL2 register. */
  lock_value = (lock_value >> (ide_sel_str_cnt - 1u)) & 1u;

  if (stream_state != STREAM_STATE_INSECURE || lock_value != 0u)
  {
      val_print(ACS_PRINT_ERR, "ERROR Write-detect failed for IDE stream state or SEL_STR_LOCK", 0);
      val_print(ACS_PRINT_ERR, " Stream state: 0x%x", stream_state);
      val_print(ACS_PRINT_ERR, " SEL_STR_LOCK: 0x%x", lock_value);
      return 1;
  }

  /* Return pass status */
  val_print(ACS_PRINT_INFO, " BDF 0x%x : PASS", bdf);
  return 0;

}

static uint32_t
pcie_rp_pas_access(uint64_t addr, uint32_t access_type, uint32_t *data)
{
  shared_data->num_access = 1;
  shared_data->shared_data_access[0].addr = addr;
  shared_data->shared_data_access[0].access_type = access_type;
  shared_data->shared_data_access[0].data = (access_type == WRITE_DATA) ? *data : 0u;
  if (val_pe_access_mut_el3())
      return 1u;
  if (access_type == READ_DATA)
      *data = (uint32_t)shared_data->shared_data_access[0].data;
  return 0u;
}

static uint32_t
pcie_rp_root_write_check(uint64_t root_addr, uint32_t request, uint32_t expected)
{
  uint32_t readback = 0u;

  if (pcie_rp_pas_access(root_addr, WRITE_DATA, &request) ||
      pcie_rp_pas_access(root_addr, READ_DATA, &readback))
      return 1u;
  if (readback != expected)
  {
      val_print(ACS_PRINT_ERR, " Root expected 0x%x", expected);
      val_print(ACS_PRINT_ERR, " Root read returned 0x%x", readback);
      return 1u;
  }
  return 0u;
}

static uint32_t
pcie_rp_prepare_stimulus(uint64_t root_addr, uint32_t original,
                         uint32_t *baseline_request, uint32_t *baseline,
                         uint32_t *attempt_request, uint32_t *attempt,
                         uint32_t write_mask)
{
  /*
   * Preserve every bit outside the platform-provided writable mask. Try
   * several values within that mask because a register can normalize a legal
   * field value. Retain effective Root readbacks for the PAS checks.
   */
  const uint32_t patterns[] = {
    TEST_DATA_1, TEST_DATA_2, ~original, 0x55555555u, 0xaaaaaaaau
  };
  uint32_t requests[sizeof(patterns) / sizeof(patterns[0])];
  uint32_t effective[sizeof(patterns) / sizeof(patterns[0])];
  uint32_t count = (uint32_t)(sizeof(patterns) / sizeof(patterns[0]));

  for (uint32_t index = 0u; index < count; ++index)
  {
      uint32_t request = (original & ~write_mask) |
                         (patterns[index] & write_mask);

      requests[index] = request;
      if (pcie_rp_pas_access(root_addr, WRITE_DATA, &request) ||
          pcie_rp_pas_access(root_addr, READ_DATA, &effective[index]))
          return 1u;
  }

  for (uint32_t base_index = 0u; base_index < count; ++base_index)
  {
      /* Zero and all-ones can also be blocked-read responses. */
      if (effective[base_index] == 0u || effective[base_index] == 0xffffffffu)
          continue;

      for (uint32_t attempt_index = 0u; attempt_index < count; ++attempt_index)
      {
          /* The unauthorized write must change a configured writable bit. */
          if (((effective[attempt_index] ^ effective[base_index]) &
               write_mask) == 0u)
              continue;

          *baseline_request = requests[base_index];
          *baseline = effective[base_index];
          *attempt_request = requests[attempt_index];
          *attempt = effective[attempt_index];

          /* Leave the register at the selected value before PAS testing. */
          if (pcie_rp_root_write_check(root_addr, *baseline_request, *baseline))
              return 1u;
          return 0u;
      }
  }

  return VAL_PCIE_RP_CHECK_INDETERMINATE;
}

uint32_t val_pcie_rp_sec_prpty_check(uint64_t *register_entry_info)
{
  static const uint64_t pas_list[] = {ROOT_PAS, NONSECURE_PAS, SECURE_PAS, REALM_PAS};
  REGISTER_INFO_TABLE *register_entry = (REGISTER_INFO_TABLE *)register_entry_info;
  uint64_t pas_addr[4], tg, reg_pa_page, reg_offset, pgt_attr_el3, original_gpi;
  uint32_t bdf, org_data = 0u, baseline_request, baseline;
  uint32_t attempt_request, attempt, write_mask, readback;
  uint32_t ret = 0u;
  uint32_t stimulus_status;
  uint32_t tdisp_enabled = 0u;
  uint32_t restore_required = 0u;
  uint32_t gpt_modified = 0u;

  if (register_entry == NULL)
      return 1u;
  if (register_entry->type != PCIE_RP)
      return 0u;
  if (register_entry->property != RMSD_WRITE_PROTECT &&
      register_entry->property != RMSD_FULL_PROTECT)
      return 1u;
  if (register_entry->access > REGISTER_ACCESS_WO ||
      (register_entry->access == REGISTER_ACCESS_RO &&
       register_entry->property == RMSD_WRITE_PROTECT))
  {
      val_print(ACS_PRINT_ERR, " Unsupported register access/property at 0x%llx",
                register_entry->address);
      return 1u;
  }
  if (register_entry->access == REGISTER_ACCESS_WO)
  {
      val_print(ACS_PRINT_WARN,
                " WO register protection cannot be determined at 0x%llx",
                register_entry->address);
      return VAL_PCIE_RP_CHECK_INDETERMINATE;
  }
  write_mask = register_entry->write_mask;
  if (register_entry->access == REGISTER_ACCESS_RW && !write_mask)
  {
      val_print(ACS_PRINT_WARN, " Writable mask is not configured for address: 0x%llx",
                register_entry->address);
      return VAL_PCIE_RP_CHECK_INDETERMINATE;
  }

  bdf = register_entry->bdf;
  val_print(ACS_PRINT_DEBUG, " Bdf: 0x%x", bdf);
  val_print(ACS_PRINT_DEBUG, " Address: 0x%llx", register_entry->address);
  val_print(ACS_PRINT_DEBUG, " Property: %d", register_entry->property);

  if (val_pcie_enable_tdisp(bdf))
  {
      val_print(ACS_PRINT_INFO, " TDISP_EN not enabled for BDF: 0x%x ", bdf);
      return 1u;
  }
  tdisp_enabled = 1u;

  tg = val_get_min_tg();
  if (!tg || (tg & (tg - 1u)) || (register_entry->address & 3u))
  {
      ret = 1u;
      goto cleanup;
  }
  reg_pa_page = register_entry->address & ~(tg - 1u);
  reg_offset = register_entry->address - reg_pa_page;
  pgt_attr_el3 = LOWER_ATTRS(PGT_ENTRY_ACCESS | SHAREABLE_ATTR(OUTER_SHAREABLE) |
                             GET_ATTR_INDEX(DEV_MEM_nGnRnE) | PGT_ENTRY_AP_RW);

  /* ILGWNF requires the RP filter itself to enforce these properties. */
  if (val_get_gpt_entry_el3(reg_pa_page, &original_gpi) ||
      val_add_gpt_entry_el3(reg_pa_page, GPT_ANY))
  {
      ret = 1u;
      goto cleanup;
  }
  gpt_modified = 1u;
  for (uint32_t index = 0u; index < 4u; ++index)
  {
      uint64_t va = val_get_free_va(tg);

      if (!va || (va & (tg - 1u)) ||
          val_add_mmu_entry_el3(va, reg_pa_page,
                            pgt_attr_el3 | LOWER_ATTRS(PAS_ATTR(pas_list[index]))))
      {
          ret = 1u;
          goto cleanup;
      }
      pas_addr[index] = va + reg_offset;
  }

  if (pcie_rp_pas_access(pas_addr[0], READ_DATA, &org_data))
  {
      ret = 1u;
      goto cleanup;
  }
  restore_required = (register_entry->access == REGISTER_ACCESS_RW);

  if (register_entry->access == REGISTER_ACCESS_RO)
  {
      if (org_data == 0u || org_data == 0xffffffffu)
      {
          val_print(ACS_PRINT_WARN,
                    " RO RP read protection indeterminate for value 0x%x", org_data);
          ret = VAL_PCIE_RP_CHECK_INDETERMINATE;
          goto cleanup;
      }

      /* Full protection of an RO register is a read-access property. */
      if (pcie_rp_pas_access(pas_addr[3], READ_DATA, &readback) ||
          readback != org_data)
      {
          val_print(ACS_PRINT_ERR, " Realm read failed for BDF: 0x%x", bdf);
          ret = 1u;
          goto cleanup;
      }
      for (uint32_t index = 1u; index <= 2u; ++index)
      {
          if (pcie_rp_pas_access(pas_addr[index], READ_DATA, &readback))
          {
              val_print(ACS_PRINT_WARN, " Read not fulfilled for PAS: 0x%llx",
                        pas_list[index]);
              ret = VAL_PCIE_RP_CHECK_INDETERMINATE;
              continue;
          }
          if (readback == org_data)
          {
              val_print(ACS_PRINT_ERR, " Read exposed data for PAS: 0x%llx", pas_list[index]);
              ret = 1u;
              goto cleanup;
          }
      }
      goto cleanup;
  }

  stimulus_status = pcie_rp_prepare_stimulus(pas_addr[0], org_data,
                                             &baseline_request, &baseline,
                                             &attempt_request, &attempt, write_mask);
  if (stimulus_status)
  {
      if (stimulus_status == VAL_PCIE_RP_CHECK_INDETERMINATE)
          val_print(ACS_PRINT_WARN, " No safe distinguishable stimulus for BDF: 0x%x", bdf);
      else
          val_print(ACS_PRINT_ERR, " Root stimulus access failed for BDF: 0x%x", bdf);
      ret = stimulus_status;
      goto cleanup;
  }
  val_print(ACS_PRINT_TEST, " Root baseline 0x%x", baseline);
  val_print(ACS_PRINT_TEST, " Configured writable mask 0x%x", write_mask);

  switch (register_entry->property)
  {
    case RMSD_WRITE_PROTECT:
      /* Reads are permitted through every PAS. */
      for (uint32_t index = 1u; index < 4u; ++index)
      {
          if (pcie_rp_pas_access(pas_addr[index], READ_DATA, &readback) ||
              readback != baseline)
          {
              val_print(ACS_PRINT_ERR, " Read failed for PAS: 0x%llx", pas_list[index]);
              ret = 1u;
              goto cleanup;
          }
      }

      /* Realm writes are permitted and must have the same effect as Root writes. */
      readback = attempt_request;
      if (pcie_rp_pas_access(pas_addr[3], WRITE_DATA, &readback) ||
          pcie_rp_pas_access(pas_addr[0], READ_DATA, &readback) ||
          readback != attempt)
      {
          val_print(ACS_PRINT_ERR, " Realm write failed for BDF: 0x%x", bdf);
          ret = 1u;
          goto cleanup;
      }
      if (pcie_rp_root_write_check(pas_addr[0], baseline_request, baseline))
      {
          ret = 1u;
          goto cleanup;
      }

      /* Non-secure and Secure writes must be ignored by the RP filter. */
      for (uint32_t index = 1u; index <= 2u; ++index)
      {
          readback = attempt_request;
          if (pcie_rp_pas_access(pas_addr[index], WRITE_DATA, &readback) ||
              pcie_rp_pas_access(pas_addr[0], READ_DATA, &readback) ||
              readback != baseline)
          {
              val_print(ACS_PRINT_ERR, " Write accepted for PAS: 0x%llx", pas_list[index]);
              ret = 1u;
              goto cleanup;
          }
      }
      break;

    case RMSD_FULL_PROTECT:
      /* Realm reads and writes are permitted. */
      if (pcie_rp_pas_access(pas_addr[3], READ_DATA, &readback) ||
          readback != baseline)
      {
          val_print(ACS_PRINT_ERR, " Realm read failed for BDF: 0x%x", bdf);
          ret = 1u;
          goto cleanup;
      }
      readback = attempt_request;
      if (pcie_rp_pas_access(pas_addr[3], WRITE_DATA, &readback) ||
          pcie_rp_pas_access(pas_addr[0], READ_DATA, &readback) ||
          readback != attempt)
      {
          val_print(ACS_PRINT_ERR, " Realm write failed for BDF: 0x%x", bdf);
          ret = 1u;
          goto cleanup;
      }
      if (pcie_rp_root_write_check(pas_addr[0], baseline_request, baseline))
      {
          ret = 1u;
          goto cleanup;
      }

      /* Non-secure and Secure reads and writes must be blocked by the RP filter. */
      for (uint32_t index = 1u; index <= 2u; ++index)
      {
          if (pcie_rp_pas_access(pas_addr[index], READ_DATA, &readback))
          {
              val_print(ACS_PRINT_WARN, " Read not fulfilled for PAS: 0x%llx",
                        pas_list[index]);
              ret = VAL_PCIE_RP_CHECK_INDETERMINATE;
          }
          else if (readback == baseline)
          {
              val_print(ACS_PRINT_ERR, " Read exposed data for PAS: 0x%llx", pas_list[index]);
              ret = 1u;
              goto cleanup;
          }

          readback = attempt_request;
          if (pcie_rp_pas_access(pas_addr[index], WRITE_DATA, &readback) ||
              pcie_rp_pas_access(pas_addr[0], READ_DATA, &readback) ||
              readback != baseline)
          {
              val_print(ACS_PRINT_ERR, " Write accepted for PAS: 0x%llx", pas_list[index]);
              ret = 1u;
              goto cleanup;
          }
      }
      break;

    default:
      ret = 1u;
      break;
  }

cleanup:
  if (restore_required)
  {
      if (pcie_rp_root_write_check(pas_addr[0], org_data, org_data))
      {
          val_print(ACS_PRINT_ERR, " Failed to restore register 0x%llx", register_entry->address);
          ret = 1u;
      }
  }

  if (gpt_modified &&
      val_add_gpt_entry_el3(reg_pa_page, original_gpi))
  {
      val_print(ACS_PRINT_ERR, " Failed to restore GPT for page 0x%llx", reg_pa_page);
      ret = 1u;
  }

  if (tdisp_enabled)
      (void)val_pcie_disable_tdisp(bdf);

  return ret;
}

uint32_t
val_pcie_get_link_exposure(uint32_t bdf, uint32_t *exposed)
{
  uint32_t status;

  if (exposed == NULL)
    return ACS_STATUS_ERR;

  status = pal_link_get_exposure(PCIE_EXTRACT_BDF_SEG(bdf),
                                 PCIE_EXTRACT_BDF_BUS(bdf),
                                 PCIE_EXTRACT_BDF_DEV(bdf),
                                 PCIE_EXTRACT_BDF_FUNC(bdf),
                                 exposed);

  if (status != 0u)
    return ACS_STATUS_ERR;

  return ACS_STATUS_PASS;
}

/**
  @brief  Determines the BAR index corresponding to the given BAR address for a PCIe device.

          This function iterates through the Base Address Registers (BARs) of the given
          PCIe device and determines which BAR index maps to the specified BAR address.

  @param  bdf         - Segment/Bus/Device/Function identifier in the format of PCIE_CREATE_BDF.
  @param  bar_address - The base address of the BAR to be identified.
  @param  bar_index   - Pointer to store the identified BAR index (0-5) if a match is found.

  @return Returns 0 on success if the BAR index is found, else returns 1 on failure.
**/
uint32_t
val_pcie_get_bar_index(uint32_t bdf, uint64_t bar_address, uint32_t *bar_index)
{
    uint32_t index = 0;
    uint32_t lower_index;
    uint32_t bar_low32bits;
    uint32_t bar_high32bits;
    uint64_t base_address;

    if (bar_index == NULL)
        return 1;

    *bar_index = ACS_INVALID_INDEX;

    while (index < TYPE0_MAX_BARS) {
        lower_index = index;
        base_address = 0u;
        bar_low32bits = 0u;
        bar_high32bits = 0u;

        /* Read the base address register at loop index */
        if (val_pcie_read_cfg(bdf, TYPE01_BAR + index * 4, &bar_low32bits) != PCIE_SUCCESS)
            return 1;

        /* Check if the BAR is Memory Mapped IO type */
        if (((bar_low32bits >> BAR_MIT_SHIFT) & BAR_MIT_MASK) == MMIO) {
            /* Check if the BAR is 64-bit decodable */
            if (((bar_low32bits >> BAR_MDT_SHIFT) & BAR_MDT_MASK) == BITS_64) {
                if ((index + 1u) >= TYPE0_MAX_BARS)
                    return 1;

                /* Read the second sequential BAR at next index */
                if (val_pcie_read_cfg(bdf, TYPE01_BAR + (index + 1) * 4,
                                      &bar_high32bits) != PCIE_SUCCESS)
                    return 1;

                /* Combine high and low 32 bits */
                base_address = ((uint64_t)bar_high32bits << 32) |
                               ((bar_low32bits) & (BAR_BASE_MASK << BAR_BASE_SHIFT));

                /* Adjust the index to skip next sequential BAR */
                index++;

            } else if (((bar_low32bits >> BAR_MDT_SHIFT) & BAR_MDT_MASK) == BITS_32) {
                /* Use only lower 32-bits for 32-bit BAR */
                base_address = ((bar_low32bits) & (BAR_BASE_MASK << BAR_BASE_SHIFT));
            } else {
                index++;
                continue;
            }

            /* Check if the given BAR address matches this base address */
            if (base_address == bar_address) {
                /* A 64-bit BAR is identified by its lower register. */
                *bar_index = lower_index;
                return 0;  // Return the BAR index
            }
        }
        index++;
    }

    return 1; // Not found
}

/**
 * @brief Probe an endpoint memory BAR size while preserving its configuration.
 *
 * @param bdf Endpoint BDF.
 * @param bar_index Lower BAR register index, starting at zero.
 * @param size Output size in bytes, including sizes above 4 GiB.
 * @return PCIE_SUCCESS on success, or PCIE_NO_MAPPING on invalid/probe failure.
 */
uint32_t
val_pcie_get_memory_bar_size(uint32_t bdf, uint32_t bar_index, uint64_t *size)
{
    uint32_t offset, low, high = 0u, command, check;
    uint32_t mask_low = 0u, mask_high = 0u, status;
    uint32_t is_64;
    uint64_t mask;

    if (size == NULL || bar_index >= TYPE0_MAX_BARS)
        return PCIE_NO_MAPPING;
    *size = 0u;
    offset = TYPE01_BAR + bar_index * sizeof(uint32_t);

    if (val_pcie_read_cfg(bdf, offset, &low) || low == PCIE_UNKNOWN_RESPONSE ||
        (low & 1u) != 0u)
        return PCIE_NO_MAPPING;

    is_64 = ((low >> BAR_MDT_SHIFT) & BAR_MDT_MASK) == BITS_64;
    if (!is_64 && ((low >> BAR_MDT_SHIFT) & BAR_MDT_MASK) != BITS_32)
        return PCIE_NO_MAPPING;
    if (is_64 && (bar_index + 1u >= TYPE0_MAX_BARS ||
                  val_pcie_read_cfg(bdf, offset + sizeof(uint32_t), &high)))
        return PCIE_NO_MAPPING;
    if (val_pcie_read_cfg(bdf, TYPE01_CR, &command) || command == PCIE_UNKNOWN_RESPONSE)
        return PCIE_NO_MAPPING;

    /* Disable I/O and memory decode. Write zero to the Status RW1C fields. */
    command &= 0xffffu;
    val_pcie_write_cfg(bdf, TYPE01_CR, command & ~3u);
    status = val_pcie_read_cfg(bdf, TYPE01_CR, &check);
    if (status || (check & 0xffffu) != (command & ~3u))
    {
        status = PCIE_NO_MAPPING;
        goto restore_command;
    }

    /* A 64-bit size mask must be read with both DWORDs set to all ones. */
    val_pcie_write_cfg(bdf, offset, BAR_SIZE_PROBE);
    if (is_64)
        val_pcie_write_cfg(bdf, offset + sizeof(uint32_t), BAR_SIZE_PROBE);
    status = val_pcie_read_cfg(bdf, offset, &mask_low);
    if (is_64 && val_pcie_read_cfg(bdf, offset + sizeof(uint32_t), &mask_high))
        status = PCIE_NO_MAPPING;

    /* Restore BARs before restoring address decode, even if a probe read failed. */
    if (is_64)
        val_pcie_write_cfg(bdf, offset + sizeof(uint32_t), high);
    val_pcie_write_cfg(bdf, offset, low);
    if (val_pcie_read_cfg(bdf, offset, &check) || check != low)
        status = PCIE_NO_MAPPING;
    if (is_64 && (val_pcie_read_cfg(bdf, offset + sizeof(uint32_t), &check) || check != high))
        status = PCIE_NO_MAPPING;

restore_command:
    val_pcie_write_cfg(bdf, TYPE01_CR, command);
    if (val_pcie_read_cfg(bdf, TYPE01_CR, &check) || (check & 0xffffu) != command)
        status = PCIE_NO_MAPPING;
    if (status || mask_low == PCIE_UNKNOWN_RESPONSE)
        return PCIE_NO_MAPPING;

    /* Extend 32-bit masks so two's complement produces a 64-bit byte count. */
    mask = ((uint64_t)(is_64 ? mask_high : ~(uint32_t)0) << 32) | (mask_low & ~0xfu);
    *size = ~mask + 1u;
    if (*size == 0u || (*size & (*size - 1u)) != 0u)
    {
        *size = 0u;
        return PCIE_NO_MAPPING;
    }
    return PCIE_SUCCESS;
}
