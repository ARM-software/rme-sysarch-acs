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

#ifndef __RME_ACS_PCIE_H__
#define __RME_ACS_PCIE_H__

#include "val_pcie_spec.h"
#include "val_cxl_spec.h"

#define PCIE_EXTRACT_BDF_SEG(bdf)  ((bdf >> 24) & 0xFF)
#define PCIE_EXTRACT_BDF_BUS(bdf)  ((bdf >> 16) & 0xFF)
#define PCIE_EXTRACT_BDF_DEV(bdf)  ((bdf >> 8) & 0xFF)
#define PCIE_EXTRACT_BDF_FUNC(bdf) (bdf & 0xFF)

#define PCIE_CREATE_BDF_PACKED(bdf)  PCIE_EXTRACT_BDF_FUNC(bdf) | \
                                    (PCIE_EXTRACT_BDF_DEV(bdf) << 3) | \
                                    (PCIE_EXTRACT_BDF_BUS(bdf) << 8)

#define PCIE_CREATE_BDF(seg, bus, dev, func) ((seg << 24) | \
                                              ((bus & 0xFF) << 16) | \
                                              ((dev & 0xFF) << 8) | func)

#define GET_DEVICE_ID(bus, dev, func) ((bus << 8) | (dev << 3) | func)

#define PCIE_BUS_SHIFT 8
#define PCIE_CFG_SIZE  4096

#define PCIE_INTERRUPT_LINE  0x3c
#define PCIE_INTERRUPT_PIN   0x3d
#define PCIE_INTERRUPT_PIN_SHIFT 0x8
#define PCIE_INTERRUPT_PIN_MASK  0xFF
#define PCIE_TYPE_ROOT_PORT  0x04 /* Root Port */
#define PCIE_TYPE_DOWNSTREAM 0x06 /* Downstream Port */
#define PCIE_TYPE_ENDPOINT   0x0  /* Express Endpoint */
#define PCIE_TYPE_LEG_END    0x01 /* Legacy Endpoint */
#define PCIE_TYPE_UPSTREAM   0x05 /* Upstream Port */
#define PCIE_TYPE_RC_END     0x09 /* Root Complex Integrated Endpoint */
#define PCI_EXT_CAPID_ACS    0x0D /* Access Control Services */
#define PCI_CAPID_ACS        0x04 /* ACS Capability Register */

#define WORD_ALIGN_MASK 0x3
#define BITS_IN_BYTE 0x8

#define PCIE_DLL_LINK_STATUS_NOT_ACTIVE       0x0
#define PCIE_DLL_LINK_STATUS_ACTIVE           0x1
#define PCIE_DLL_LINK_ACTIVE_NOT_SUPPORTED    0x2

#define REG_MASK(end, start) (((~(uint32_t)0 << (start)) & \
                             (((uint64_t)1 << ((end)+1)) - 1)) >> (start))
#define REG_SHIFT(alignment_byte_cnt, start) (((alignment_byte_cnt)*BITS_IN_BYTE) + start)

#define MAX_BITFIELD_ENTRIES 100
#define ERR_STRING_SIZE 64

#define MEM_OFFSET_SMALL   0x10
#define MEM_OFFSET_MEDIUM  0x1000
#define MEM_OFFSET_LARGE   0x100000
#define MEM_SHIFT          20
#define MEM_BASE_SHIFT     16
#define BAR_MASK           0xFFFFFFF0
#define MSI_BIR_MASK       0xFFFFFFF8

/* Allocation includes the entry count and the flexible device array. */
#define PCIE_DEVICE_BDF_TABLE_SZ 8192

typedef enum {
  HEADER = 0,
  PCIE_CAP = 1,
  PCIE_ECAP = 2
} BITFIELD_REGISTER_TYPE;

typedef enum {
  VAL_DVSEC_SELECT_AUTO = 0,
  VAL_DVSEC_SELECT_RMEDA,
  VAL_DVSEC_SELECT_RMECDA
} VAL_DVSEC_SELECT;

typedef enum {
  HW_INIT = 0,
  READ_ONLY = 1,
  STICKY_RO = 2,
  RSVDP_RO = 3,
  RSVDZ_RO = 4,
  READ_WRITE = 5,
  STICKY_RW = 6,
  WRITE_DETECT = 7
} BITFIELD_ATTR_TYPE;

/**
  @brief    Structure describes bit-field representation of PCIe config registers
  @reg_type         Bit-filed can be part of one of the following registers:
                        0: PCIe header register
                        1: PCIe capability register
                        2: PCie extended capability register
  @icap_id          Applicable only to PCIe capability register type
  @ecap_id          Applicable only to PCIe extended cabality register type
  @reg_offset       Offset is from one of the following memory mapped base addresses:
                        ECAM base address for reg_type = 0
                        ECAM cap_id structure base address for reg_type = 1
                        ECAM ecap_id structure base address for reg_type = 2
  @dev_port_bitmask Bitmask containing the type of PCIe device/port to which this
                            bf is applicable. Can take one of values in DEVICE_BITSMASK enum.
  @start            Bit-field start position within a register
  @end              Bit-field end position in a register
  @cfg_value        Bit-field configured value
  @attr             Bit-field configured attribute
  @err_str1         Error string related to lost config value
  @err_str2         Error string related to lost attribute
**/

typedef struct {
  BITFIELD_REGISTER_TYPE reg_type;
  uint16_t               cap_id;
  uint16_t               ecap_id;
  uint16_t               reg_offset;
  uint16_t               dev_port_bitmask;
  uint8_t                start;
  uint8_t                end;
  uint32_t               cfg_value;
  BITFIELD_ATTR_TYPE     attr;
  char                   err_str1[ERR_STRING_SIZE];
  char                   err_str2[ERR_STRING_SIZE];
} pcie_cfgreg_bitfield_entry;

typedef enum {
  MMIO = 0,
  IO = 1
} MEM_INDICATOR_TYPE;

typedef enum {
  BITS_32 = 0,
  BITS_64 = 2
} MEM_DECODE_TYPE;

typedef enum {
  NON_PREFETCHABLE = 0,
  PREFETCHABLE = 1
} MEM_TYPE;

typedef struct {
  uint32_t bdf;
  uint32_t rp_bdf;
} pcie_device_attr;

typedef struct {
  uint32_t num_entries;
  pcie_device_attr device[];         ///< in the format of Segment/Bus/Dev/Func
} pcie_device_bdf_table;

#define PCIE_DEVICE_BDF_TABLE_CAPACITY                                                             \
  ((PCIE_DEVICE_BDF_TABLE_SZ - sizeof(pcie_device_bdf_table)) / sizeof(pcie_device_attr))

typedef struct pcie_endpoint_cfg {
  uint32_t command;
  uint32_t bar[6];
  uint32_t valid;
} PCIE_ENDPOINT_CFG;

void     val_pcie_write_cfg(uint32_t bdf, uint32_t offset, uint32_t data);
void     val_pcie_io_write_cfg(uint32_t bdf, uint32_t offset, uint32_t data);
uint32_t val_pcie_read_cfg(uint32_t bdf, uint32_t offset, uint32_t *data);
uint32_t val_get_msi_vectors(uint32_t bdf, PERIPHERAL_VECTOR_LIST **mvector);
uint64_t val_pcie_get_bdf_config_addr(uint32_t bdf);
uint32_t val_pcie_map_root_config(uint32_t bdf, uint64_t *cfg_va_out);

uint32_t val_pcie_bar_mem_read(uint32_t bdf, uint64_t address, uint32_t *data);
uint32_t val_pcie_bar_mem_write(uint32_t bdf, uint64_t address, uint32_t data);
uint32_t val_pcie_enable_tdisp(uint32_t bdf);
uint32_t val_pcie_disable_tdisp(uint32_t bdf);
void *val_register_table_ptr(void);
/* RP protection cannot be determined from the available observations. */
#define VAL_PCIE_RP_CHECK_INDETERMINATE 2u

uint32_t val_pcie_rp_sec_prpty_check(uint64_t *register_entry_info);
/* PCIE VAL APIs */
void val_pcie_enumerate(void);
addr_t val_pcie_get_ecam_base(uint32_t rp_bdf);
void *val_pcie_bdf_table_ptr(void);
uint32_t val_pcie_get_max_bdf(void);
uint32_t val_pcie_is_devicedma_64bit(uint32_t bdf);
uint32_t val_pcie_device_driver_present(uint32_t bdf);
uint32_t val_pcie_scan_bridge_devices_and_check_memtype(uint32_t bdf);
void val_pcie_read_ext_cap_word(uint32_t bdf, uint32_t ext_cap_id, uint8_t offset, uint16_t *val);
uint32_t val_pcie_get_pcie_type(uint32_t bdf);
uint32_t val_pcie_p2p_support(void);
uint32_t val_pcie_dev_p2p_support(uint32_t bdf);
uint32_t val_pcie_multifunction_support(uint32_t bdf);
uint32_t val_pcie_is_onchip_peripheral(uint32_t bdf);
uint32_t val_pcie_device_port_type(uint32_t bdf);
uint32_t val_pcie_find_capability(uint32_t bdf, uint32_t cid_type,
                                           uint32_t cid, uint32_t *cid_offset);
uint32_t val_pcie_find_vendor_dvsec(uint32_t bdf,
                                    uint16_t vendor_id,
                                    uint16_t dvsec_id,
                                    uint32_t *cid_offset);
void val_pcie_disable_bme(uint32_t bdf);
void val_pcie_enable_bme(uint32_t bdf);
uint32_t val_pcie_enable_ats(uint32_t bdf,
                             uint32_t *ats_cap_base,
                             uint32_t *ats_ctrl_orig);
void val_pcie_disable_msa(uint32_t bdf);
void val_pcie_enable_msa(uint32_t bdf);
uint32_t val_pcie_is_msa_enabled(uint32_t bdf);
void val_pcie_clear_urd(uint32_t bdf);
uint32_t val_pcie_is_urd(uint32_t bdf);
void val_pcie_enable_eru(uint32_t bdf);
void val_pcie_disable_eru(uint32_t bdf);
uint32_t val_pcie_bitfield_check(uint32_t bdf,
                                 uint64_t *bf_entry,
                                 VAL_DVSEC_SELECT dvsec_select);
uint32_t val_pcie_register_bitfields_check(uint64_t *bf_info_table,
                                           uint32_t table_size,
                                           VAL_DVSEC_SELECT dvsec_select);
uint32_t val_pcie_function_header_type(uint32_t bdf);
void val_pcie_get_mmio_bar(uint32_t bdf, uint64_t *base);
uint32_t val_pcie_get_downstream_function(uint32_t bdf, uint32_t *dsf_bdf);
uint32_t val_pcie_is_downstream_bdf(uint32_t root_bdf,
                                    uint32_t secondary_bus,
                                    uint32_t subordinate_bus,
                                    uint32_t candidate_bdf);
uint32_t val_pcie_get_rootport(uint32_t bdf, uint32_t *rp_bdf);
uint32_t val_pcie_get_link_exposure(uint32_t bdf, uint32_t *exposed);
uint8_t val_pcie_parent_is_rootport(uint32_t dsf_bdf, uint32_t *rp_bdf);
uint8_t val_pcie_is_host_bridge(uint32_t bdf);
void val_pcie_clear_device_status_error(uint32_t bdf);
uint32_t val_pcie_is_device_status_error(uint32_t bdf);
uint32_t val_pcie_is_sig_target_abort(uint32_t bdf);
void val_pcie_clear_sig_target_abort(uint32_t bdf);
uint32_t val_pcie_mem_get_offset(uint32_t type);
uint32_t val_pcie_get_bar_index(uint32_t bdf, uint64_t bar_address, uint32_t *bar_index);
uint32_t val_pcie_get_memory_bar_size(uint32_t bdf, uint32_t bar_index, uint64_t *size);
void val_pcie_enable_io_space(uint32_t bdf);
void val_pcie_disable_io_space(uint32_t bdf);

typedef enum {
  PCIE_INFO_NUM_ECAM = 1,
  PCIE_INFO_ECAM,
  PCIE_INFO_MCFG_ECAM,
  PCIE_INFO_START_BUS,
  PCIE_INFO_END_BUS,
  PCIE_INFO_SEGMENT
} PCIE_INFO_e;

uint64_t
val_pcie_get_info(PCIE_INFO_e type, uint32_t index);

uint32_t
val_pci_get_legacy_irq_map(uint32_t bdf, PERIPHERAL_IRQ_MAP *irq_map);

uint32_t
val_pcie_is_device_behind_smmu(uint32_t bdf);

uint32_t
val_pcie_get_device_type(uint32_t bdf);

uint32_t
val_pcie_get_root_port_bdf(uint32_t *bdf);

uint32_t
val_pcie_get_snoop_bit(uint32_t bdf);

uint32_t
val_pcie_get_dma_support(uint32_t bdf);

uint32_t
val_pcie_get_dma_coherent(uint32_t bdf);

uint32_t
val_pcie_io_read_cfg(uint32_t bdf, uint32_t offset, uint32_t *data);

uint32_t
val_pcie_get_rp_transaction_frwd_support(uint32_t bdf);

uint32_t
val_pcie_is_cache_present(uint32_t bdf);

uint32_t
val_pcie_data_link_layer_status(uint32_t bdf);

uint32_t
val_pcie_check_interrupt_status(uint32_t bdf);

uint32_t
val_pcie_get_max_pasid_width(uint32_t bdf, uint32_t *max_pasid_width);

uint32_t
val_pcie_get_ecam_index(uint32_t bdf, uint32_t *ecam_index);

/* Check NS/S write detection using the table bits; restore through Root PAS.
 * ACS_STATUS_ERR means register restoration failed and probing must stop.
 */
uint32_t
val_pcie_write_detect_bitfield_check(uint32_t bdf, uint64_t *bitfield_entry,
                                     uint32_t ide_sel_str_cnt, uint64_t access_pas);

uint32_t
val_pcie_find_vendor_dvsec(uint32_t bdf, uint16_t vendor_id, uint16_t dvsec_id,
                                                             uint32_t *offset_out);

uint32_t
val_pcie_find_da_capability(uint32_t bdf, uint32_t *cid_offset);

uint32_t
val_pcie_find_cda_capability(uint32_t bdf, uint32_t *cid_offset);

uint32_t
val_pcie_read_rmecda_ctl1(uint32_t bdf, uint32_t *value);

uint32_t
val_pcie_get_root_port_id(uint32_t bdf, uint32_t *port_id);

uint32_t
val_pcie_save_endpoint_cfg(uint32_t endpoint_bdf, PCIE_ENDPOINT_CFG *cfg);

void
val_pcie_restore_endpoint_cfg(uint32_t endpoint_bdf, const PCIE_ENDPOINT_CFG *cfg);

uint32_t
val_pcie_reset_endpoint(uint32_t rp_bdf, uint32_t endpoint_bdf);

#endif
