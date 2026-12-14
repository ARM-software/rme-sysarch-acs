/** @file
 * Copyright (c) 2022, 2024-2026, Arm Limited or its affiliates. All rights reserved.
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
/**
 * This file contains REFERENCE CODE for Exerciser PAL layer.
 * The API's and MACROS needs to be populate as per platform config.
**/

#include  <Library/ShellCEntryLib.h>
#include  <Library/UefiBootServicesTableLib.h>
#include  <Library/UefiLib.h>
#include  <Library/ShellLib.h>
#include  <Library/PrintLib.h>
#include  <Library/BaseMemoryLib.h>
#include  <include/pal_pcie_enum.h>
#include "include/pal_uefi.h"
#include "include/pal_exerciser.h"

/**
  @brief This API will return the ECSR base address of particular BAR Index
**/
UINT64
pal_exerciser_get_ecsr_base (
  UINT32 Bdf,
  UINT32 BarIndex
  )
{
  return pal_pcie_get_base(Bdf, BarIndex);
}

UINT64
pal_exerciser_get_pcie_config_offset(UINT32 Bdf)
{
  UINT32 bus     = PCIE_EXTRACT_BDF_BUS(Bdf);
  UINT32 dev     = PCIE_EXTRACT_BDF_DEV(Bdf);
  UINT32 func    = PCIE_EXTRACT_BDF_FUNC(Bdf);
  UINT64 cfg_addr;

   /* There are 8 functions / device, 32 devices / Bus and each has a 4KB config space */
  cfg_addr = (bus * PCIE_MAX_DEV * PCIE_MAX_FUNC * 4096) + \
               (dev * PCIE_MAX_FUNC * 4096) + (func * 4096);

  return cfg_addr;
}

/**
  @brief Wait for the command to finish before consuming its status.
  A timeout leaves the command outstanding; it must not be reprogrammed.
**/
static UINT32
pal_exerciser_wait_dma(UINT64 Base)
{
    UINT32 poll;
    UINT32 status;

    for (poll = 0; poll < EXERCISER_DMA_POLL_LIMIT; ++poll) {
        if ((pal_mmio_read(Base + DMACTL1) & EXERCISER_DMA_TRIGGER_MASK) == 0) {
            status = pal_mmio_read(Base + DMASTATUS) & EXERCISER_DMA_STATUS_MASK;
            pal_mmio_write(Base + DMASTATUS, EXERCISER_DMA_STATUS_CLEAR);
            return status;
        }
    }

    return EXERCISER_DMA_TIMEOUT;
}

/**
  @brief Trigger DMA and return the completed result, or a software failure.
**/
UINT32
pal_exerciser_start_dma_direction(UINT64 Base, EXERCISER_DMA_ATTR Direction)
{
    UINT32 control;

    if (Direction != EDMA_TO_DEVICE && Direction != EDMA_FROM_DEVICE)
        return EXERCISER_DMA_INVALID;

    control = pal_mmio_read(Base + DMACTL1);
    if (control & EXERCISER_DMA_TRIGGER_MASK)
        return EXERCISER_DMA_BUSY;

    control &= ~EXERCISER_DMA_DIRECTION_MASK;
    if (Direction == EDMA_FROM_DEVICE)
        control |= EXERCISER_DMA_DIRECTION_MASK;

    pal_mmio_write(Base + DMASTATUS, EXERCISER_DMA_STATUS_CLEAR);
    pal_mmio_write(Base + DMACTL1, control | EXERCISER_DMA_TRIGGER_START);
    return pal_exerciser_wait_dma(Base);
}

/**
  @brief This function finds the Eror Injection capability and return 0 if it finds.
**/
UINT32
pal_exerciser_find_error_injection_capability (
  UINT32 Bdf,
  UINT32 *Offset
  )
{
  UINT32 TempId;
  UINT32 Data;
  UINT64 Ecam;
  UINT32 IdMask;
  UINT32 PtrMask;
  UINT32 PtrOffset;
  UINT64 NxtPtr = 0;

  Ecam = pal_pcie_get_mcfg_ecam_for_bdf(Bdf);
  NxtPtr = PCIE_CAP_OFFSET;

  /* Serach in PCIe extended configuration space */
  IdMask = PCIE_CAP_ID_MASK;
  PtrMask = PCIE_NXT_CAP_PTR_MASK;
  PtrOffset = PCIE_CAP_PTR_OFFSET;

  while (NxtPtr)
  {
    Data = pal_mmio_read(Ecam + pal_exerciser_get_pcie_config_offset(Bdf) + NxtPtr);
    TempId = Data & IdMask;

    /* Check for DEVSEC capability ID */
    if (TempId == DVSEC){
        Data = pal_mmio_read(Ecam + pal_exerciser_get_pcie_config_offset(Bdf) + NxtPtr + DVSEC_CTRL);
        TempId = Data & IdMask;

        /* Check for DVSEC_ID in Control register*/
        if (TempId == 0x1){
            *Offset = NxtPtr;
            return 0;
        }
    }
    NxtPtr = (Data >> PtrOffset) & PtrMask;
  }
  rme_print(ACS_PRINT_ERR,L" No capabilities found",0);
  return 1;
}

/**
  @brief This function finds the PCI capability and return 0 if it finds.
**/
UINT32
pal_exerciser_find_pcie_capability (
  UINT32 ID,
  UINT32 Bdf,
  UINT32 Value,
  UINT32 *Offset
  )
{
  UINT64 NxtPtr = 0;
  UINT32 Data;
  UINT32 TempId;
  UINT64 Ecam;
  UINT32 IdMask;
  UINT32 PtrMask;
  UINT32 PtrOffset;

  Ecam = pal_pcie_get_mcfg_ecam_for_bdf(Bdf);
  NxtPtr = PCIE_CAP_OFFSET;

  if (Value == 1) {
      IdMask = PCIE_CAP_ID_MASK;
      PtrMask = PCIE_NXT_CAP_PTR_MASK;
      PtrOffset = PCIE_CAP_PTR_OFFSET;
      NxtPtr = PCIE_CAP_OFFSET;
  }
  else {
      IdMask = PCI_CAP_ID_MASK;
      PtrMask = PCI_NXT_CAP_PTR_MASK;
      PtrOffset = PCI_CAP_PTR_OFFSET;
      NxtPtr = (pal_mmio_read(Ecam + CAP_PTR_OFFSET + pal_exerciser_get_pcie_config_offset(Bdf))) & CAP_PTR_MASK;
  }
  while (NxtPtr != 0) {
    Data = pal_mmio_read(Ecam + pal_exerciser_get_pcie_config_offset(Bdf) + NxtPtr);
    TempId = Data & IdMask;
    if (TempId == ID){
        *Offset = NxtPtr;
        return 0;
    }
    NxtPtr = (Data >> PtrOffset) & PtrMask;
  }
  rme_print(ACS_PRINT_ERR,L" No capabilities found",0);
  return 1;
}

/**
  @brief   This API writes the configuration parameters of the PCIe stimulus generation hardware
  @param   Type         - Parameter type that needs to be set in the stimulus hadrware
  @param   Value1       - Parameter 1 that needs to be set
  @param   Value2       - Parameter 2 that needs to be set
  @param   Instance     - Stimulus hardware instance number
  @return  Status       - SUCCESS if the input paramter type is successfully written
**/
UINT32 pal_exerciser_set_param (
  EXERCISER_PARAM_TYPE Type,
  UINT64 Value1,
  UINT64 Value2,
  UINT32 Bdf
  )
{
  UINT32 Data;
  UINT64 Base;
  UINT32 CapabilityOffset = 0;
  UINT64 Ecam;

  Base = pal_exerciser_get_ecsr_base(Bdf,0);
  Ecam = pal_pcie_get_mcfg_ecam_for_bdf(Bdf); // Getting the ECAM address

  switch (Type) {

      case SNOOP_ATTRIBUTES:
          return 0;

      case LEGACY_IRQ:
          return 0;

      case DMA_ATTRIBUTES:
          /* Do not change the address/length of an outstanding command. */
          if (pal_mmio_read(Base + DMACTL1) & EXERCISER_DMA_TRIGGER_MASK)
              return EXERCISER_DMA_BUSY;
          if (Value2 > 0xFFFFFFFFULL)
              return EXERCISER_DMA_INVALID;
          pal_mmio_write64(Base + DMA_BUS_ADDR, Value1);
          /* DMASTATUS immediately follows this 32-bit register. */
          pal_mmio_write(Base + DMA_LEN, (UINT32)Value2);
          return EXERCISER_DMA_SUCCESS;

      case P2P_ATTRIBUTES:
          return 0;

      case PASID_ATTRIBUTES:
          Data = pal_mmio_read(Base + DMACTL1);
          Data &= ~(PASID_LEN_MASK << PASID_LEN_SHIFT);
          Data |= ((Value1 - 16) & PASID_LEN_MASK) << PASID_LEN_SHIFT;
          pal_mmio_write(Base + DMACTL1, Data);
          return 0;

      case MSIX_ATTRIBUTES:
          return 0;

      case CFG_TXN_ATTRIBUTES:
          switch (Value1) {

            case TXN_REQ_ID:
                /* Change Requester ID for DMA Transaction.*/
                Data = (Value2 & RID_VALUE_MASK) | RID_VALID_MASK;
                pal_mmio_write(Base + RID_CTL_REG, Data);
                return 0;
            case TXN_REQ_ID_VALID:
                switch (Value2)
                {
                    case RID_VALID:
                        Data = pal_mmio_read(Base + RID_CTL_REG);
                        Data |= RID_VALID_MASK;
                        pal_mmio_write(Base + RID_CTL_REG, Data);
                        return 0;
                    case RID_NOT_VALID:
                        pal_mmio_write(Base + RID_CTL_REG, 0);
                        return 0;
                }
            case TXN_ADDR_TYPE:
                /* Change Address Type for DMA Transaction.*/
                Data = pal_mmio_read(Base + DMACTL1);
                Data &= ~(0x3u << 10);
                switch (Value2)
                {
                    case AT_UNTRANSLATED:
                        Data |= (0x1u << 10);
                        break;
                    case AT_TRANSLATED:
                        Data |= (0x2u << 10);
                        break;
                    case AT_RESERVED:
                        Data |= (0x3u << 10);
                        break;
                    default:
                        return 1;
                }
                pal_mmio_write(Base + DMACTL1, Data);
                return 0;
            case TXN_ATC_ENTRY:
                Data = pal_mmio_read(Base + DMACTL1);
                if (Value2 == ATC_ENTRY_ENABLE)
                    Data |= DMA_USE_ATC_ENTRY_MASK;
                else if (Value2 == ATC_ENTRY_DISABLE)
                    Data &= ~DMA_USE_ATC_ENTRY_MASK;
                else
                    return 1;
                pal_mmio_write(Base + DMACTL1, Data);
                return 0;
            default:
                return 1;
          }

    case ERROR_INJECT_TYPE:
        pal_exerciser_find_error_injection_capability(Bdf, &CapabilityOffset);
        Data = pal_mmio_read(Ecam + CapabilityOffset +
                             pal_exerciser_get_pcie_config_offset(Bdf) + DVSEC_CTRL);
        Data = ((Value1 << ERR_CODE_SHIFT) | (Value2 << FATAL_SHIFT));
        pal_mmio_write(Ecam + CapabilityOffset + DVSEC_CTRL +
                             pal_exerciser_get_pcie_config_offset(Bdf), Data);
        if (Value1 <= 0x7)
                return 2;
        else
                return 3;

    case EXERCISER_CXL_CMD_OP:
        pal_mmio_write(Base + CXL_CMD_OP, (UINT32)Value1);
        rme_print(ACS_PRINT_DEBUG, L" CXL_CMD_OP write 0x%x", (UINT32)Value1);
        return 0;

    case EXERCISER_CXL_CMD_ADDR:
        pal_mmio_write(Base + CXL_CMD_ADDR_LO, (UINT32)Value1);
        pal_mmio_write(Base + CXL_CMD_ADDR_HI, (UINT32)(Value1 >> 32));
        return 0;

    case EXERCISER_CXL_CMD_DATA0:
        pal_mmio_write(Base + CXL_CMD_DATA0_LO, (UINT32)Value1);
        pal_mmio_write(Base + CXL_CMD_DATA0_HI, (UINT32)(Value1 >> 32));
        return 0;

    case EXERCISER_SEC_SID:
        /* Setting Non-secure and releasing the override are distinct operations. */
        Data = (Value1 == EXERCISER_SEC_SID_DEFAULT) ? 0u :
               ((UINT32)(Value1 & SEC_SID_VALUE_REG_MASK) | SEC_SID_VALUE_REG_VALID);
        pal_mmio_write(Base + SEC_SID_VALUE_REG, Data);
        return 0;

    case EXERCISER_ATS_REQUEST_ATTRIBUTES:
        if ((Value1 & ~(ATS_REQUEST_ATTR_T | ATS_REQUEST_ATTR_XT)) != 0u)
            return 1;
        Data = pal_mmio_read(Base + ATSCTL) & ~ATS_REQUEST_ATTR_REG_MASK;
        if ((Value1 & ATS_REQUEST_ATTR_T) != 0u)
            Data |= ATS_REQUEST_T_MASK;
        if ((Value1 & ATS_REQUEST_ATTR_XT) != 0u)
            Data |= ATS_REQUEST_XT_MASK;
        pal_mmio_write(Base + ATSCTL, Data);
        return 0;

    case EXERCISER_TEE_ATTRIBUTES:
        pal_mmio_write(Base + TEE_ATTR_CTL, (UINT32)Value1 & EXERCISER_TEE_ATTR_MASK);
        return 0;

    default:
        return 1;
  }
}

/**
  @brief   This API reads the configuration parameters of the PCIe stimulus generation hardware
  @param   Type         - Parameter type that needs to be read from the stimulus hadrware
  @param   Value1       - Parameter 1 that is read from hardware
  @param   Value2       - Parameter 2 that is read from hardware
  @param   Instance     - Stimulus hardware instance number
  @return  Status       - SUCCESS if the requested paramter type is successfully read
**/
UINT32
pal_exerciser_get_param (
  EXERCISER_PARAM_TYPE Type,
  UINT64 *Value1,
  UINT64 *Value2,
  UINT32 Bdf
  )
{
  UINT32 Status;
  UINT32 Temp;
  UINT64 Base;
  UINT32 tx_attr;
  UINT32 addr_low = 0;
  UINT32 addr_high = 0;
  UINT32 data_low = 0;
  UINT32 data_high = 0;

  Base = pal_exerciser_get_ecsr_base(Bdf,0);
  switch (Type) {

      case SNOOP_ATTRIBUTES:
          return 0;
      case LEGACY_IRQ:
          *Value1 = pal_mmio_read(Base + INTXCTL);
          return pal_mmio_read(Base + INTXCTL) | MASK_BIT ;
      case DMA_ATTRIBUTES:
          *Value1 = pal_mmio_read(Base + DMA_BUS_ADDR); // Reading the data from DMA Control Register 2
          *Value2 = pal_mmio_read(Base + DMA_LEN); // Reading the data from DMA Control Register 3
          Temp = pal_mmio_read(Base + DMASTATUS);
          Status = Temp & MASK_BIT;// returning the DMA status
          return Status;
      case P2P_ATTRIBUTES:
          return 0;
      case PASID_ATTRIBUTES:
          *Value1 = ((pal_mmio_read(Base + DMACTL1) >> PASID_LEN_SHIFT) & PASID_LEN_MASK) + 16;
          return 0;
      case MSIX_ATTRIBUTES:
          *Value1 = pal_mmio_read(Base + MSICTL);
          return pal_mmio_read(Base + MSICTL) | MASK_BIT;

      case EXERCISER_TEE_STIMULUS:
          *Value1 = Base + TEE_ATTR_CTL;
          *Value2 = 0u;
          return 0;

      case EXERCISER_TEE_ATTRIBUTES:
          /* Read back the programmed T/XT control and DMA control register. */
          *Value1 = pal_mmio_read(Base + TEE_ATTR_CTL);
          *Value2 = pal_mmio_read(Base + DMACTL1);
          return 0;
      case ATS_RES_ATTRIBUTES:
          *Value1 = (UINT64)pal_mmio_read(Base + ATS_ADDR);
          *Value1 |= (UINT64)pal_mmio_read(Base + ATS_ADDR + 4) << 32;
          if (Value2 != NULL)
              *Value2 = pal_mmio_read(Base + ATS_REPLY);
          return 0;
      case EXERCISER_CXL_CMD_DATA0:
          *Value1 = (UINT64)pal_mmio_read(Base + CXL_CMD_DATA0_LO);
          *Value1 |= ((UINT64)pal_mmio_read(Base + CXL_CMD_DATA0_HI)) << 32;
          return 0;
      case EXERCISER_SEC_SID:
          *Value1 = (UINT64)(pal_mmio_read(Base + SEC_SID_VALUE_REG) & SEC_SID_VALUE_REG_MASK);
          return 0;
      case CFG_TXN_ATTRIBUTES:
      case TRANSACTION_TYPE:
      case ADDRESS_ATTRIBUTES:
      case DATA_ATTRIBUTES:
      case TRANSACTION_RECORD:
          if ((Value1 == NULL) ||
              ((Type == TRANSACTION_RECORD) && (Value2 == NULL)))
              return 1;

          /* Get the first entry and check for validity */
          tx_attr = pal_mmio_read(Base + TXN_TRACE);
          if (tx_attr == TXN_INVALID)
              return 1;

          /* Obtain all the recorded information of the packet in the format.
               ________________________________
              |         TX ATTRIBUTES          |
              |      CFG/MEM ADDRESS_LO        |
              |      CFG/MEM ADDRESS_HI        |
              |           DATA_LO              |
              |           DATA_HI              |
              |________________________________|
          */
          addr_low = pal_mmio_read(Base + TXN_TRACE);
          addr_high = pal_mmio_read(Base + TXN_TRACE);
          data_low = pal_mmio_read(Base + TXN_TRACE);
          data_high = pal_mmio_read(Base + TXN_TRACE);

          if (Type == CFG_TXN_ATTRIBUTES)
              *Value1 = tx_attr & MASK_BIT;

          /* 0 - Read, 1 - Write */
          else if (Type == TRANSACTION_TYPE)
              if (tx_attr & 0x2)
                  *Value2 = CFG_READ;
              else
                  *Value2 = CFG_WRITE;

          else if (Type == ADDRESS_ATTRIBUTES)
               *Value1 = addr_low | ((UINT64)addr_high << 32);

          else if (Type == DATA_ATTRIBUTES)
               *Value1 = data_low | ((UINT64)data_high << 32);

          else if (Type == TRANSACTION_RECORD)
          {
              *Value1 = tx_attr;
              *Value2 = addr_low | ((UINT64)addr_high << 32);
          }

          return 0;
      default:
          return 1;
  }
}

/**
  @brief   This API sets the state of the PCIe stimulus generation hardware
  @param   State        - State that needs to be set for the stimulus hadrware
  @param   Value        - Additional information associated with the state
  @param   Instance     - Stimulus hardware instance number
  @return  Status       - SUCCESS if the input state is successfully written to hardware
**/
UINT32
pal_exerciser_set_state (
  EXERCISER_STATE State,
  UINT64 *Value,
  UINT32 Instance
  )
{
    return 0;
}

/**
  @brief   This API obtains the state of the PCIe stimulus generation hardware
  @param   State        - State that is read from the stimulus hadrware
  @param   Bdf          - Stimulus hardware bdf number
  @return  Status       - SUCCESS if the state is successfully read from hardware
**/
UINT32
pal_exerciser_get_state (
  EXERCISER_STATE *State,
  UINT32 Bdf
  )
{
    *State = EXERCISER_ON;
    return 0;
}

/**
  @brief   This API performs the input operation using the PCIe stimulus generation hardware
  @param   Ops          - Operation thta needs to be performed with the stimulus hadrware
  @param   Value        - Additional information to perform the operation
  @param   Instance     - Stimulus hardware instance number
  @return  Status       - SUCCESS if the operation is successfully performed using the hardware
**/
UINT32
pal_exerciser_ops (
  EXERCISER_OPS Ops,
  UINT64 Param,
  UINT32 Bdf
  )
{
  static UINT64 TransactionMonitorBase;
  static UINT32 TransactionMonitorBdf;
  static BOOLEAN TransactionMonitorBaseValid = FALSE;
  UINT64 Base;
  UINT64 Ecam;
  UINT32 CapabilityOffset = 0;
  UINT32 data, poll;

  /*
   * Resolving BAR0 reads endpoint configuration space. During STOP those
   * reads would be captured by the still-enabled monitor and could consume
   * the complete transaction trace. Reuse the base resolved before START.
   */
  if ((Ops == STOP_TXN_MONITOR) && TransactionMonitorBaseValid &&
      (TransactionMonitorBdf == Bdf))
    Base = TransactionMonitorBase;
  else
    Base = pal_exerciser_get_ecsr_base(Bdf,0);

  Ecam = pal_pcie_get_mcfg_ecam_for_bdf(Bdf); // Getting the ECAM address
  switch(Ops){

    case DMA_WAIT:
        return pal_exerciser_wait_dma(Base);

    case START_DMA:
        switch (Param) {

            case EDMA_NO_SUPPORT:
                return EXERCISER_DMA_INVALID;
            case EDMA_COHERENT:
                return EXERCISER_DMA_INVALID;
            case EDMA_NOT_COHERENT:
                return EXERCISER_DMA_INVALID;
            case EDMA_FROM_DEVICE:
                return pal_exerciser_start_dma_direction(Base, EDMA_FROM_DEVICE);// DMA from Device
            case EDMA_TO_DEVICE:
                return pal_exerciser_start_dma_direction(Base, EDMA_TO_DEVICE);// DMA to Device
            default:
                return EXERCISER_DMA_INVALID;
        }

    case GENERATE_MSI:
        /* Param is the msi_index */
        pal_mmio_write( Base + MSICTL ,(pal_mmio_read(Base + MSICTL) | (MSI_GENERATION_MASK) | (Param)));
        return 0;

    case GENERATE_L_INTR:
        pal_mmio_write(Base + INTXCTL , (pal_mmio_read(Base + INTXCTL) | MASK_BIT));
        return 0; //Legacy interrupt

    case MEM_READ:
        return 0;

    case MEM_WRITE:
        return 0;

    case CLEAR_INTR:
        pal_mmio_write(Base + INTXCTL , (pal_mmio_read(Base + INTXCTL) & CLR_INTR_MASK));
        return 0;

    case PASID_TLP_START:
        data = pal_mmio_read(Base + DMACTL1);
        data |= (MASK_BIT << PASID_EN_SHIFT);
        pal_mmio_write(Base + DMACTL1, data);
        data = ((Param & PASID_VAL_MASK));
        pal_mmio_write(Base + PASID_VAL, data);

        if (!pal_exerciser_find_pcie_capability(PASID, Bdf, PCIE, &CapabilityOffset)) {
            pal_mmio_write(Ecam + pal_exerciser_get_pcie_config_offset(Bdf) + CapabilityOffset + PCIE_CAP_CTRL_OFFSET,
                            (pal_mmio_read(Ecam + pal_exerciser_get_pcie_config_offset(Bdf) + CapabilityOffset + PCIE_CAP_CTRL_OFFSET)) | PCIE_CAP_EN_MASK);
            return 0;
        }
        return 1;

    case PASID_TLP_STOP:
        pal_mmio_write(Base + DMACTL1, (pal_mmio_read(Base + DMACTL1) & PASID_TLP_STOP_MASK));

        if (!pal_exerciser_find_pcie_capability(PASID, Bdf, PCIE, &CapabilityOffset)) {
            pal_mmio_write(Ecam + pal_exerciser_get_pcie_config_offset(Bdf) + CapabilityOffset + PCIE_CAP_CTRL_OFFSET,
                            (pal_mmio_read(Ecam + pal_exerciser_get_pcie_config_offset(Bdf) + CapabilityOffset + PCIE_CAP_CTRL_OFFSET)) & PCIE_CAP_DIS_MASK);
            return 0;
        }
        return 1;

    case TXN_NO_SNOOP_ENABLE:
        pal_mmio_write(Base + DMACTL1, (pal_mmio_read(Base + DMACTL1)) | NO_SNOOP_START_MASK);//enabling the NO SNOOP
        return 0;

    case TXN_NO_SNOOP_DISABLE:
        pal_mmio_write(Base + DMACTL1, (pal_mmio_read(Base + DMACTL1)) & NO_SNOOP_STOP_MASK);//disabling the NO SNOOP
        return 0;

    case ATS_TXN_REQ:
        pal_mmio_write(Base + DMA_BUS_ADDR, Param);
        pal_mmio_write(Base + ATSCTL,
                       (pal_mmio_read(Base + ATSCTL) & ATS_REQUEST_ATTR_REG_MASK) |
                       ATS_TRIGGER);
        /* Status is valid only after the translation is no longer in flight. */
        for (poll = 0; poll < EXERCISER_ATS_POLL_LIMIT; ++poll) {
            data = pal_mmio_read(Base + ATSCTL);
            if (!(data & ATS_IN_FLIGHT))
                return !(data & ATS_STATUS);
        }
        return 1;

    case ATS_INV_CACHE:
        pal_mmio_write(Base + ATSCTL,
                       (pal_mmio_read(Base + ATSCTL) & ATS_REQUEST_ATTR_REG_MASK) |
                       ATS_INV);
        return 0;

    case CXL_CMD_START:
        {
        UINT32 cmd;
        UINT32 opcode;

        cmd = pal_mmio_read(Base + CXL_CMD_REG);
        rme_print(ACS_PRINT_DEBUG, L" CXL_CMD_START prev cmd 0x%x", cmd);
        opcode = cmd & CXL_CMD_OP_MASK;
        if ((cmd & CXL_CMD_STATUS_MASK) == CXL_CMD_STATUS_ERR)
        {
            UINT32 idx;

            pal_mmio_write(Base + CXL_CMD_REG, opcode | CXL_CMD_CLEAR_ERR);
            for (idx = 0u; idx < 10000u; ++idx)
            {
                data = pal_mmio_read(Base + CXL_CMD_REG);
                if ((data & CXL_CMD_STATUS_MASK) != CXL_CMD_STATUS_ERR)
                    break;
            }
            if (idx == 10000u)
                return 1;
        }

        pal_mmio_write(Base + CXL_CMD_REG, opcode | CXL_CMD_TRIGGER);
        rme_print(ACS_PRINT_DEBUG, L" CXL_CMD_REG trigger write 0x%x",
                  opcode | CXL_CMD_TRIGGER);
        for (UINT32 idx = 0u; idx < 10000u; ++idx)
        {
            data = pal_mmio_read(Base + CXL_CMD_REG);
            if ((data & CXL_CMD_STATUS_MASK) == CXL_CMD_STATUS_DONE)
                return 0;
            if ((data & CXL_CMD_STATUS_MASK) == CXL_CMD_STATUS_ERR)
            {
                rme_print(ACS_PRINT_DEBUG, L" CXL_CMD_START error cmd 0x%x", data);
                return 1;
            }
        }
        rme_print(ACS_PRINT_DEBUG, L" CXL_CMD_START timed out for BDF 0x%x", Bdf);
        return 1;
        }

    case START_TXN_MONITOR:
        TransactionMonitorBase = Base;
        TransactionMonitorBdf = Bdf;
        TransactionMonitorBaseValid = TRUE;
        pal_mmio_write(Base + TXN_CTRL_BASE, TXN_START);
        return 0;
    case STOP_TXN_MONITOR:
        pal_mmio_write(Base + TXN_CTRL_BASE, TXN_STOP);
        TransactionMonitorBaseValid = FALSE;
        return 0;

    case INJECT_ERROR:
        pal_exerciser_find_error_injection_capability(Bdf, &CapabilityOffset);
        data = pal_mmio_read(Ecam + pal_exerciser_get_pcie_config_offset(Bdf) +
                             CapabilityOffset + DVSEC_CTRL);
        data = data | (1 << ERROR_INJECT_BIT);
        pal_mmio_write(Ecam + pal_exerciser_get_pcie_config_offset(Bdf) + CapabilityOffset +
                       DVSEC_CTRL, data);
        return Param;

    default:
        return PCIE_CAP_NOT_FOUND;
  }
}

/**
  @brief  Ask a TDI to originate an attributed BISnp request.

  @param  Bdf        Exerciser endpoint BDF identifying the TDI.
  @param  TargetHpa  Target host physical address.
  @param  PasRealm   Nonzero to request Realm Access PAS.
  @param  Result     Request result flags: VALID plus EMITTED or BLOCKED, and
                     the observed host response when the request was emitted.

  @return 0 when the platform returned a valid result, nonzero otherwise.
**/
UINT32
pal_cda_tdi_snoop_attempt (
  UINT32 Bdf,
  UINT64 TargetHpa,
  UINT32 PasRealm,
  UINT32 *Result
  )
{
  UINT64 RawResult = 0u;
  UINT32 SecSid;
  UINT32 Status;

  if (Result == NULL)
    return 1;
  *Result = 0u;

  SecSid = (PasRealm != 0u) ? SEC_SID_VALUE_REG_MASK : 0u;
  Status = pal_exerciser_set_param(EXERCISER_SEC_SID,
                                   SecSid,
                                   0u,
                                   Bdf);
  if (Status == 0u)
    Status = pal_exerciser_set_param(EXERCISER_CXL_CMD_OP,
                                     CXL_CMD_OP_BISNP,
                                     0u,
                                     Bdf);
  if (Status == 0u)
    Status = pal_exerciser_set_param(EXERCISER_CXL_CMD_ADDR,
                                     TargetHpa,
                                     0u,
                                     Bdf);

  /* Do not interpret data left by an earlier command as a snoop result. */
  if (Status == 0u)
    Status = pal_exerciser_set_param(EXERCISER_CXL_CMD_DATA0, 0u, 0u, Bdf);

  if (Status == 0u)
    Status = pal_exerciser_ops(CXL_CMD_START, 0u, Bdf);
  if (Status == 0u)
    Status = pal_exerciser_get_param(EXERCISER_CXL_CMD_DATA0,
                                     &RawResult,
                                     NULL,
                                     Bdf);

  (void)pal_exerciser_set_param(EXERCISER_SEC_SID, EXERCISER_SEC_SID_DEFAULT, 0u, Bdf);
  if (Status != 0u)
    return 1;

  /*
   * A status-only BISnp command completes successfully after the upstream
   * transaction succeeds. DATA0 is zero when no detailed result is supplied.
   * Retain explicit observations when available. A command error alone cannot
   * distinguish local blocking from host rejection and is not normalized here.
   */
  if (RawResult == 0u)
    *Result = CXL_SNOOP_RESULT_VALID | CXL_SNOOP_RESULT_EMITTED |
              CXL_SNOOP_RESULT_HOST_ACCEPTED;
  else
    *Result = (UINT32)RawResult;

  return 0;
}

/*
 * No portable register configures/verifies the host's PA/MECID associations
 * and cache-residency knowledge. A platform port must supply that setup plus
 * a genuine host snoop stimulus and snoop-specific transaction records.
 * The default implementation leaves state unchanged and reports unsupported.
 */
UINT32
pal_cda_host_snoop_prepare(UINT32 RootBdf, UINT32 EndpointBdf,
                            UINT64 PermittedHpa, UINT64 UnknownHpa)
{
  (void)RootBdf;
  (void)EndpointBdf;
  (void)PermittedHpa;
  (void)UnknownHpa;
  return PAL_CDA_SNOOP_UNSUPPORTED;
}

UINT32
pal_cda_host_snoop_trigger(UINT32 EndpointBdf, UINT64 TargetHpa)
{
  (void)EndpointBdf;
  (void)TargetHpa;
  return PAL_CDA_SNOOP_UNSUPPORTED;
}

UINT32
pal_cda_host_snoop_restore(UINT32 EndpointBdf)
{
  (void)EndpointBdf;
  return PAL_CDA_SNOOP_SUCCESS;
}

/**
  @brief   This API returns test specific data from the PCIe stimulus generation hardware
  @param   type         - data type for which the data needs to be returned
  @param   data         - test specific data to be be filled by pal layer
  @param   instance     - Stimulus hardware instance number
  @return  status       - SUCCESS if the requested data is successfully filled
**/
UINT32
pal_exerciser_get_data (
  EXERCISER_DATA_TYPE Type,
  exerciser_data_t *Data,
  UINT32 Bdf,
  UINT64 Ecam
  )
{
  UINT32 Index;
  UINT64 EcamBase;
  UINT64 EcamBAR0;
  UINT64 EcamBAR;

  EcamBase = (Ecam + pal_exerciser_get_pcie_config_offset(Bdf));

  //In the Latest version of RME 6.0 this part of the test is obsolete hence filling the reg with same data
  UINT32 offset_table[TEST_REG_COUNT] = {0x00,0x08,0x00,0x08,0x00,0x08,0x00,0x08,0x00,0x08};
  UINT32 attr_table[TEST_REG_COUNT] = {ACCESS_TYPE_RD,ACCESS_TYPE_RD,ACCESS_TYPE_RD,ACCESS_TYPE_RD,ACCESS_TYPE_RD,
                                       ACCESS_TYPE_RD,ACCESS_TYPE_RD,ACCESS_TYPE_RD,ACCESS_TYPE_RD,ACCESS_TYPE_RD,};

  switch(Type){
      case EXERCISER_DATA_CFG_SPACE:
          for (Index = 0; Index < TEST_REG_COUNT; Index++) {
              Data->cfg_space.reg[Index].offset = (offset_table[Index] + pal_exerciser_get_pcie_config_offset (Bdf));
              Data->cfg_space.reg[Index].attribute = attr_table[Index];
              Data->cfg_space.reg[Index].value = pal_mmio_read(EcamBase + offset_table[Index]);
          }
          return 0;
      case EXERCISER_DATA_BAR0_SPACE:
          EcamBAR0 = pal_exerciser_get_ecsr_base(Bdf, 0);
          Data->bar_space.base_addr = (void *)EcamBAR0;
          if (((pal_exerciser_get_ecsr_base(Bdf,0) >> PREFETCHABLE_BIT_SHIFT) & MASK_BIT) == 0x1)
              Data->bar_space.type = MMIO_PREFETCHABLE;
          else
              Data->bar_space.type = MMIO_NON_PREFETCHABLE;
          return 0;
      case EXERCISER_DATA_MMIO_SPACE:
          Index = 1;
          Data->bar_space.base_addr = 0;
          while (Index < TYPE0_MAX_BARS)
          {
              EcamBAR = pal_exerciser_get_ecsr_base(Bdf, Index);

              /* Check if the BAR is Memory Mapped IO type */
              if (((EcamBAR >> BAR_MIT_SHIFT) & BAR_MIT_MASK) == MMIO)
              {
                  Data->bar_space.base_addr = (void *)(EcamBAR);
                  if (((EcamBAR >> PREFETCHABLE_BIT_SHIFT) & MASK_BIT) == 0x1)
                      Data->bar_space.type = MMIO_PREFETCHABLE;
                  else
                      Data->bar_space.type = MMIO_NON_PREFETCHABLE;

                  Data->bar_space.base_addr = (void *)EcamBAR;

                  return 0;
              }

              if (((EcamBAR >> BAR_MDT_SHIFT) & BAR_MDT_MASK) == BITS_64)
              {

                  /* Adjust the index to skip next sequential BAR */
                  Index++;
              }

              /* Adjust index to point to next BAR */
              Index++;
          }

          return 1;

      default:
          return 1;
    }
}

/**
  @brief   This API checks if the given Bdf is an exerciser
  @param   Bdf         - Bdf of the device
  @return  status      - 1 if bdf is exerciser
                         0 if bdf is not exerciser
**/
UINT32
pal_is_bdf_exerciser(UINT32 bdf)
{
  UINT64 Ecam;
  UINT32 vendor_dev_id;
  Ecam = pal_pcie_get_mcfg_ecam_for_bdf(bdf);

  vendor_dev_id = pal_mmio_read(Ecam + pal_exerciser_get_pcie_config_offset(bdf));
  if (vendor_dev_id == EXERCISER_ID)
     return 1;
  else
     return 0;
}
