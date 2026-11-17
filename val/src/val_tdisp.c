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

#include "include/val.h"
#include "include/val_interface.h"
#include "include/val_common.h"
#include "include/val_memory.h"
#include "include/val_pcie.h"
#include "include/val_tdisp.h"

#if ENABLE_SPDM
#include "acs_libspdm_config.h"
#include "library/spdm_return_status.h"
#include "library/pci_tdisp_requester_lib.h"
#endif

/**
  @brief  Write a 16-bit value in little-endian order.
**/
void
val_tdisp_write_u16_le(uint8_t *buf, uint32_t offset, uint16_t value)
{
  buf[offset] = (uint8_t)(value & 0xFFu);
  buf[offset + 1u] = (uint8_t)((value >> 8) & 0xFFu);
}

/**
  @brief  Write a 32-bit value in little-endian order.
**/
void
val_tdisp_write_u32_le(uint8_t *buf, uint32_t offset, uint32_t value)
{
  buf[offset] = (uint8_t)(value & 0xFFu);
  buf[offset + 1u] = (uint8_t)((value >> 8) & 0xFFu);
  buf[offset + 2u] = (uint8_t)((value >> 16) & 0xFFu);
  buf[offset + 3u] = (uint8_t)((value >> 24) & 0xFFu);
}

/**
  @brief  Write a 64-bit value in little-endian order.
**/
void
val_tdisp_write_u64_le(uint8_t *buf, uint32_t offset, uint64_t value)
{
  val_tdisp_write_u32_le(buf, offset, (uint32_t)(value & 0xFFFFFFFFu));
  val_tdisp_write_u32_le(buf, offset + 4u, (uint32_t)(value >> 32));
}

#if ENABLE_SPDM
/**
  @brief  Initialize the TDISP common message header.
**/
static void
val_tdisp_init_header(uint8_t *buf,
                      uint8_t msg_type,
                      const pci_tdisp_interface_id_t *interface_id)
{
  uint32_t function_id;
  uint64_t reserved;

  function_id = 0;
  reserved = 0;

  if (interface_id != NULL) {
    function_id = interface_id->function_id;
    reserved = interface_id->reserved;
  }

  buf[VAL_TDISP_HDR_VERSION_OFF] = PCI_TDISP_MESSAGE_VERSION;
  buf[VAL_TDISP_HDR_MSG_TYPE_OFF] = msg_type;
  val_tdisp_write_u16_le(buf, VAL_TDISP_HDR_RESERVED_OFF, 0);
  val_tdisp_write_u32_le(buf, VAL_TDISP_HDR_INTERFACE_OFF, function_id);
  val_tdisp_write_u64_le(buf, VAL_TDISP_HDR_INTERFACE_OFF + 4u, reserved);
}

static void
val_tdisp_init_vdm_header(uint8_t *buf)
{
  buf[VAL_TDISP_VDM_HDR_OFF + VAL_TDISP_VDM_HDR_REG_OFF] =
    VAL_TDISP_ARM_VDM_REGISTRY_ID_PCISIG;
  buf[VAL_TDISP_VDM_HDR_OFF + VAL_TDISP_VDM_HDR_LEN_OFF] =
    VAL_TDISP_ARM_VDM_VENDOR_ID_LEN;
  /* Vendor ID is a 16-bit field written in little-endian. */
  val_tdisp_write_u16_le(
    buf,
    VAL_TDISP_VDM_HDR_OFF + VAL_TDISP_VDM_HDR_VENDOR_OFF,
    VAL_TDISP_ARM_VDM_VENDOR_ID);
}

static void
val_tdisp_init_req_resp_header(uint8_t *buf, uint8_t msg_type)
{
  buf[VAL_TDISP_REQ_RESP_HDR_OFF + VAL_TDISP_REQ_RESP_VER_OFF] =
    VAL_TDISP_ARM_VDM_VERSION;
  buf[VAL_TDISP_REQ_RESP_HDR_OFF + VAL_TDISP_REQ_RESP_TYPE_OFF] = msg_type;
  val_tdisp_write_u16_le(buf,
                         VAL_TDISP_REQ_RESP_HDR_OFF +
                         VAL_TDISP_REQ_RESP_RSV_OFF,
                         0);
}

/**
  @brief  Send and receive an Arm TDISP VDM message.
**/
static uint32_t
val_tdisp_vdm_send_common(val_spdm_context_t *context,
                          uint32_t session_id,
                          const void *request,
                          uint32_t request_size,
                          uint8_t *response,
                          uint32_t *response_size)
{
  libspdm_return_t lib_status;
  size_t rsp_size;

  if ((context == NULL) || (context->spdm_context == NULL) ||
      (request == NULL) || (response == NULL) || (response_size == NULL)) {
    return ACS_STATUS_ERR;
  }

  if (*response_size >= LIBPCIDOE_SPDM_VENDOR_MAX_MESSAGE_SIZE)
    *response_size = (uint32_t)(LIBPCIDOE_SPDM_VENDOR_MAX_MESSAGE_SIZE - 1u);

  rsp_size = (size_t)(*response_size);
  lib_status = pci_tdisp_send_receive_data(context->spdm_context,
                                           &session_id,
                                           request,
                                           (size_t)request_size,
                                           response,
                                           &rsp_size);
  if (LIBSPDM_STATUS_IS_ERROR(lib_status)) {
    val_print(ACS_PRINT_ERR,
              " TDISP VDM send/recv failed 0x%x",
              lib_status);
    return ACS_STATUS_ERR;
	}

	*response_size = (uint32_t)rsp_size;
	return ACS_STATUS_PASS;
}
#endif

/**
  @brief  Send an Arm TDISP VDM GET_VERSION request.

  @param  context       SPDM context.
  @param  session_id    SPDM session identifier.
  @param  interface_id  TDISP interface identifier.
  @param  response      Response buffer.
  @param  response_size Response buffer size in/out.
  @return ACS_STATUS_PASS/SKIP/ERR.
**/
uint32_t
val_tdisp_vdm_get_version(val_spdm_context_t *context,
                          uint32_t session_id,
                          const pci_tdisp_interface_id_t *interface_id,
                          uint8_t *response,
                          uint32_t *response_size)
{
#if !defined(LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES) || \
    (LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES == 0)
  (void)context;
  (void)session_id;
  (void)interface_id;
  (void)response;
  (void)response_size;

  return ACS_STATUS_SKIP;
#else
  uint8_t request[VAL_TDISP_ARM_VDM_BASE_SIZE];
  uint32_t status;

  val_memory_set(request, sizeof(request), 0);
  val_tdisp_init_header(request, PCI_TDISP_VDM_REQ, interface_id);
  val_tdisp_init_vdm_header(request);
  val_tdisp_init_req_resp_header(request,
                                 VAL_TDISP_ARM_MSG_GET_VERSION_REQ);

  status = val_tdisp_vdm_send_common(context,
                                         session_id,
                                         request,
                                         (uint32_t)sizeof(request),
                                         response,
                                         response_size);
  return status;
#endif
}

/**
  @brief  Send an Arm TDISP VDM GET_DEV_PROP request.

  @param  context       SPDM context.
  @param  session_id    SPDM session identifier.
  @param  interface_id  TDISP interface identifier.
  @param  response      Response buffer.
  @param  response_size Response buffer size in/out.
  @return ACS_STATUS_PASS/SKIP/ERR.
**/
uint32_t
val_tdisp_vdm_get_dev_prop(val_spdm_context_t *context,
                           uint32_t session_id,
                           const pci_tdisp_interface_id_t *interface_id,
                           uint8_t *response,
                           uint32_t *response_size)
{
#if !defined(LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES) || \
    (LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES == 0)
  (void)context;
  (void)session_id;
  (void)interface_id;
  (void)response;
  (void)response_size;

  return ACS_STATUS_SKIP;
#else
  uint8_t request[VAL_TDISP_ARM_VDM_BASE_SIZE];
  uint32_t status;

  val_memory_set(request, sizeof(request), 0);
  val_tdisp_init_header(request, PCI_TDISP_VDM_REQ, interface_id);
  val_tdisp_init_vdm_header(request);
  val_tdisp_init_req_resp_header(request,
                                 VAL_TDISP_ARM_MSG_GET_DEV_PROP_REQ);

  status = val_tdisp_vdm_send_common(context,
                                         session_id,
                                         request,
                                         (uint32_t)sizeof(request),
                                         response,
                                         response_size);
  return status;
#endif
}

/**
  @brief  Read the Arm TDISP device properties for an endpoint.

  The helper owns the temporary SPDM session and validates the response before
  returning the property bitmap.

  @param  endpoint_bdf   Endpoint BDF identifying the TDI.
  @param  properties_out Output device-property bitmap.

  @return ACS_STATUS_PASS/SKIP/ERR from the request and session operations, or
          ACS_STATUS_FAIL when the responder returns a malformed response.
**/
uint32_t
val_tdisp_get_device_properties(uint32_t endpoint_bdf,
                                uint32_t *properties_out)
{
#if ENABLE_SPDM
  pci_tdisp_interface_id_t interface_id;
  val_spdm_context_t spdm_ctx;
  uint8_t response[VAL_TDISP_ARM_VDM_MAX_RSP_SIZE];
  uint32_t response_size;
  uint32_t session_id;
  uint32_t status;

  if (properties_out == NULL)
    return ACS_STATUS_ERR;

  *properties_out = 0u;
  session_id = 0u;
  response_size = (uint32_t)sizeof(response);
  val_memory_set(&spdm_ctx, sizeof(spdm_ctx), 0);
  val_memory_set(response, sizeof(response), 0);

  interface_id.function_id = (uint32_t)PCIE_CREATE_BDF_PACKED(endpoint_bdf);
  interface_id.reserved = 0ull;

  status = val_spdm_session_open(endpoint_bdf, &spdm_ctx, &session_id);
  if (status != ACS_STATUS_PASS)
    return status;

  status = val_tdisp_vdm_get_dev_prop(&spdm_ctx,
                                      session_id,
                                      &interface_id,
                                      response,
                                      &response_size);
  if (status == ACS_STATUS_PASS)
  {
    if (response_size < (VAL_TDISP_ARM_VDM_BASE_SIZE + sizeof(uint32_t)))
    {
      val_print(ACS_PRINT_ERR, " TDISP: GET_DEV_PROP response too small", 0);
      status = ACS_STATUS_FAIL;
    }
    else if ((response[VAL_TDISP_HDR_MSG_TYPE_OFF] != PCI_TDISP_VDM_RSP) ||
             (response[VAL_TDISP_REQ_RESP_HDR_OFF +
                       VAL_TDISP_REQ_RESP_TYPE_OFF] !=
              VAL_TDISP_ARM_MSG_GET_DEV_PROP_RESP))
    {
      val_print(ACS_PRINT_ERR, " TDISP: invalid GET_DEV_PROP response", 0);
      status = ACS_STATUS_FAIL;
    }
    else
    {
      *properties_out =
        (uint32_t)response[VAL_TDISP_GET_DEV_PROP_PROP_OFF] |
        ((uint32_t)response[VAL_TDISP_GET_DEV_PROP_PROP_OFF + 1u] << 8) |
        ((uint32_t)response[VAL_TDISP_GET_DEV_PROP_PROP_OFF + 2u] << 16) |
        ((uint32_t)response[VAL_TDISP_GET_DEV_PROP_PROP_OFF + 3u] << 24);
    }
  }

  if (val_spdm_session_close(&spdm_ctx, session_id) != ACS_STATUS_PASS)
  {
    val_print(ACS_PRINT_ERR, " TDISP: SPDM session close failed", 0);
    if (status == ACS_STATUS_PASS)
      status = ACS_STATUS_FAIL;
  }

  return status;
#else
  (void)endpoint_bdf;
  (void)properties_out;

  return ACS_STATUS_SKIP;
#endif
}

/**
  @brief  Send an Arm TDISP VDM SET_INTERFACE request.

  @param  context       SPDM context.
  @param  session_id    SPDM session identifier.
  @param  interface_id  TDISP interface identifier.
  @param  pmecid        Primary MECID to set.
  @param  response      Response buffer.
  @param  response_size Response buffer size in/out.
  @return ACS_STATUS_PASS/SKIP/ERR.
**/
uint32_t
val_tdisp_vdm_set_interface(val_spdm_context_t *context,
                            uint32_t session_id,
                            const pci_tdisp_interface_id_t *interface_id,
                            uint16_t pmecid,
                            uint8_t *response,
                            uint32_t *response_size)
{
#if !defined(LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES) || \
    (LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES == 0)
  (void)context;
  (void)session_id;
  (void)interface_id;
  (void)pmecid;
  (void)response;
  (void)response_size;

  return ACS_STATUS_SKIP;
#else
  uint8_t request[VAL_TDISP_SET_IF_REQ_SIZE];
  uint32_t status;

  val_memory_set(request, sizeof(request), 0);
  val_tdisp_init_header(request, PCI_TDISP_VDM_REQ, interface_id);
  val_tdisp_init_vdm_header(request);
  val_tdisp_init_req_resp_header(request,
                                 VAL_TDISP_ARM_MSG_SET_INTERFACE_REQ);
  val_tdisp_write_u32_le(request, VAL_TDISP_SET_IF_PROP_OFF,
                         (uint32_t)pmecid);

  status = val_tdisp_vdm_send_common(context,
                                         session_id,
                                         request,
                                         (uint32_t)sizeof(request),
                                         response,
                                         response_size);
  return status;
#endif
}

/**
  @brief  Configure the primary MECID of a CONFIG_UNLOCKED TDI.

  The helper owns the temporary SPDM session and validates the success-path
  SET_INTERFACE response before returning.

  @param  endpoint_bdf  Endpoint BDF identifying the TDI.
  @param  pmecid        Primary MECID to configure.

  @return ACS_STATUS_PASS/SKIP/ERR, or ACS_STATUS_FAIL for a malformed
          response or an interface in the wrong state.
**/
uint32_t
val_tdisp_configure_pmecid(uint32_t endpoint_bdf, uint16_t pmecid)
{
#if ENABLE_SPDM
  pci_tdisp_interface_id_t interface_id;
  val_spdm_context_t spdm_ctx;
  uint8_t response[VAL_TDISP_ARM_VDM_MAX_RSP_SIZE];
  uint8_t tdi_state;
  uint32_t response_size;
  uint32_t session_id;
  uint32_t status;

  val_memory_set(&spdm_ctx, sizeof(spdm_ctx), 0);
  val_memory_set(response, sizeof(response), 0);
  interface_id.function_id = (uint32_t)PCIE_CREATE_BDF_PACKED(endpoint_bdf);
  interface_id.reserved = 0ull;
  session_id = 0u;

  status = val_spdm_session_open(endpoint_bdf, &spdm_ctx, &session_id);
  if (status != ACS_STATUS_PASS)
    return status;

  status = val_tdisp_get_interface_state(&spdm_ctx,
                                          session_id,
                                          &interface_id,
                                          &tdi_state);
  if (status != ACS_STATUS_PASS)
    goto close_session;

  if (tdi_state != PCI_TDISP_INTERFACE_STATE_CONFIG_UNLOCKED)
  {
    val_print(ACS_PRINT_INFO,
              " TDISP: PMECID configuration requires CONFIG_UNLOCKED, state 0x%x",
              (uint64_t)tdi_state);
    status = ACS_STATUS_FAIL;
    goto close_session;
  }

  response_size = (uint32_t)sizeof(response);
  status = val_tdisp_vdm_set_interface(&spdm_ctx,
                                        session_id,
                                        &interface_id,
                                        pmecid,
                                        response,
                                        &response_size);
  if (status != ACS_STATUS_PASS)
    goto close_session;

  if ((response_size < VAL_TDISP_SET_IF_RESP_SIZE) ||
      (response[VAL_TDISP_HDR_MSG_TYPE_OFF] != PCI_TDISP_VDM_RSP) ||
      (response[VAL_TDISP_REQ_RESP_HDR_OFF +
                VAL_TDISP_REQ_RESP_TYPE_OFF] !=
       VAL_TDISP_ARM_MSG_SET_INTERFACE_RESP))
  {
    val_print(ACS_PRINT_ERR, " TDISP: invalid SET_INTERFACE response", 0);
    status = ACS_STATUS_FAIL;
  }

close_session:
  if (val_spdm_session_close(&spdm_ctx, session_id) != ACS_STATUS_PASS)
  {
    val_print(ACS_PRINT_ERR, " TDISP: SPDM session close failed", 0);
    if (status == ACS_STATUS_PASS)
      status = ACS_STATUS_FAIL;
  }

  return status;
#else
  (void)endpoint_bdf;
  (void)pmecid;

  return ACS_STATUS_SKIP;
#endif
}

/**
  @brief  Send a raw Arm TDISP VDM request buffer.

  @param  context       SPDM context.
  @param  session_id    SPDM session identifier.
  @param  request       Raw request buffer.
  @param  request_size  Size of request buffer.
  @param  response      Response buffer.
  @param  response_size Response buffer size in/out.
  @return ACS_STATUS_PASS/SKIP/ERR.
**/
uint32_t
val_tdisp_vdm_send_raw_request(val_spdm_context_t *context,
                               uint32_t session_id,
                               const uint8_t *request,
                               uint32_t request_size,
                               uint8_t *response,
                               uint32_t *response_size)
{
#if !defined(LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES) || \
    (LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES == 0)
  (void)context;
  (void)session_id;
  (void)request;
  (void)request_size;
  (void)response;
  (void)response_size;

  return ACS_STATUS_SKIP;
#else
  return val_tdisp_vdm_send_common(context,
                                       session_id,
                                       request,
                                       request_size,
                                       response,
                                       response_size);
#endif
}

/**
  @brief  Get the TDISP interface state using SPDM.

  @param  context       SPDM context.
  @param  session_id    SPDM session identifier.
  @param  interface_id  TDISP interface identifier.
  @param  tdi_state     Pointer to return the interface state.
  @return ACS_STATUS_PASS/SKIP/ERR.
**/
uint32_t
val_tdisp_get_interface_state(val_spdm_context_t *context,
                              uint32_t session_id,
                              const pci_tdisp_interface_id_t *interface_id,
                              uint8_t *tdi_state)
{
#if ENABLE_SPDM
  return val_spdm_send_pci_tdisp_get_interface_state(context,
                                                     session_id,
                                                     interface_id,
                                                     tdi_state);
#else
  (void)context;
  (void)session_id;
  (void)interface_id;
  (void)tdi_state;
  return ACS_STATUS_SKIP;
#endif
}

/**
  @brief  Stop a TDISP interface and verify it reaches CONFIG_UNLOCKED.

  @param  spdm_ctx      SPDM context.
  @param  session_id    SPDM session identifier.
  @param  interface_id  TDISP interface identifier.

  @return ACS_STATUS_PASS if STOP succeeds and the interface is CONFIG_UNLOCKED.
**/
uint32_t
val_tdisp_stop_to_config_unlocked(val_spdm_context_t *spdm_ctx,
                                  uint32_t session_id,
                                  const pci_tdisp_interface_id_t *interface_id)
{
#if ENABLE_SPDM
  uint8_t tdi_state;
  uint32_t status;

  if ((spdm_ctx == NULL) || (session_id == 0u) || (interface_id == NULL))
    return ACS_STATUS_ERR;

  status = val_spdm_send_pci_tdisp_stop_interface(spdm_ctx,
                                                  session_id,
                                                  interface_id);
  if (status != ACS_STATUS_PASS)
    return status;

  status = val_tdisp_get_interface_state(spdm_ctx,
                                         session_id,
                                         interface_id,
                                         &tdi_state);
  if (status != ACS_STATUS_PASS)
    return status;

  if (tdi_state != PCI_TDISP_INTERFACE_STATE_CONFIG_UNLOCKED)
  {
    val_print(ACS_PRINT_ERR,
              " TDISP: interface state after STOP is 0x%x",
              (uint64_t)tdi_state);
    return ACS_STATUS_FAIL;
  }

  return ACS_STATUS_PASS;
#else
  (void)spdm_ctx;
  (void)session_id;
  (void)interface_id;

  return ACS_STATUS_SKIP;
#endif
}

/**
  @brief  Open an SPDM session and lock a TDI interface.

  The optional report buffer is filled while the interface is CONFIG_LOCKED,
  before START_INTERFACE. This lets callers consume reported MMIO ranges before
  installing the final host access policy.
**/
uint32_t
val_tdisp_lock_interface(uint32_t endpoint_bdf,
                         uint64_t mmio_reporting_offset,
                         val_spdm_context_t *spdm_ctx,
                         uint32_t *session_id_out,
                         pci_tdisp_interface_id_t *interface_id_out,
                         uint8_t *start_nonce_out,
                         uint8_t *interface_report,
                         uint32_t *interface_report_size)
{
#if ENABLE_SPDM
  pci_tdisp_requester_capabilities_t req_caps;
  pci_tdisp_responder_capabilities_t rsp_caps;
  pci_tdisp_lock_interface_param_t lock_param;
  uint32_t session_id;
  uint32_t status;
  uint8_t tdi_state;

  if ((spdm_ctx == NULL) || (session_id_out == NULL) ||
      (interface_id_out == NULL) || (start_nonce_out == NULL) ||
      ((interface_report == NULL) != (interface_report_size == NULL)))
    return ACS_STATUS_ERR;

  *session_id_out = 0u;
  val_memory_set(spdm_ctx, sizeof(*spdm_ctx), 0);
  val_memory_set(&req_caps, sizeof(req_caps), 0);
  val_memory_set(&rsp_caps, sizeof(rsp_caps), 0);
  val_memory_set(&lock_param, sizeof(lock_param), 0);
  val_memory_set(start_nonce_out, PCI_TDISP_START_INTERFACE_NONCE_SIZE, 0);

  interface_id_out->function_id = (uint32_t)PCIE_CREATE_BDF_PACKED(endpoint_bdf);
  interface_id_out->reserved = 0ull;

  status = val_spdm_session_open(endpoint_bdf, spdm_ctx, &session_id);
  if (status != ACS_STATUS_PASS)
    return status;

  status = val_spdm_send_pci_tdisp_get_version(spdm_ctx,
                                               session_id,
                                               interface_id_out);
  if (status != ACS_STATUS_PASS)
    goto close_session;

  status = val_spdm_send_pci_tdisp_get_capabilities(spdm_ctx,
                                                    session_id,
                                                    interface_id_out,
                                                    &req_caps,
                                                    &rsp_caps);
  if (status != ACS_STATUS_PASS)
    goto close_session;

  /* A preceding failed test may have closed SPDM with the TDI still in RUN.
   * STOP is required before a new LOCK; closing SPDM does not unlock the TDI.
   */
  status = val_tdisp_get_interface_state(spdm_ctx, session_id,
                                        interface_id_out, &tdi_state);
  if (status != ACS_STATUS_PASS)
    goto close_session;
  if (tdi_state != PCI_TDISP_INTERFACE_STATE_CONFIG_UNLOCKED)
  {
    val_print(ACS_PRINT_WARN, " TDISP: recovering state 0x%x before LOCK", tdi_state);
    val_print(ACS_PRINT_WARN, " EP BDF 0x%x", endpoint_bdf);
    status = val_tdisp_stop_to_config_unlocked(spdm_ctx, session_id, interface_id_out);
    if (status != ACS_STATUS_PASS)
      goto close_session;
  }

  lock_param.mmio_reporting_offset = mmio_reporting_offset;
  status = val_spdm_send_pci_tdisp_lock_interface(spdm_ctx,
                                                  session_id,
                                                  interface_id_out,
                                                  &lock_param,
                                                  start_nonce_out);
  if (status != ACS_STATUS_PASS)
    goto close_session;

  status = val_tdisp_get_interface_state(spdm_ctx,
                                         session_id,
                                         interface_id_out,
                                         &tdi_state);
  if (status != ACS_STATUS_PASS)
    goto stop_interface;

  if (tdi_state != PCI_TDISP_INTERFACE_STATE_CONFIG_LOCKED)
  {
    val_print(ACS_PRINT_INFO, " TDISP: interface not CONFIG_LOCKED 0x%x", tdi_state);
    status = ACS_STATUS_SKIP;
    goto stop_interface;
  }

  if (interface_report != NULL)
  {
    status = val_spdm_send_pci_tdisp_get_interface_report(spdm_ctx,
                                                           session_id,
                                                           interface_id_out,
                                                           interface_report,
                                                           interface_report_size);
    if (status != ACS_STATUS_PASS)
      goto stop_interface;
  }

  *session_id_out = session_id;
  return ACS_STATUS_PASS;

stop_interface:
  (void)val_spdm_send_pci_tdisp_stop_interface(spdm_ctx,
                                                session_id,
                                                interface_id_out);
close_session:
  (void)val_spdm_session_close(spdm_ctx, session_id);
  return status;
#else
  (void)endpoint_bdf;
  (void)mmio_reporting_offset;
  (void)spdm_ctx;
  (void)session_id_out;
  (void)interface_id_out;
  (void)start_nonce_out;
  (void)interface_report;
  (void)interface_report_size;

  return ACS_STATUS_SKIP;
#endif
}

/** Start a CONFIG_LOCKED TDI interface and verify that it reaches RUN. */
uint32_t
val_tdisp_start_locked_interface(val_spdm_context_t *spdm_ctx,
                                 uint32_t session_id,
                                 const pci_tdisp_interface_id_t *interface_id,
                                 const uint8_t *start_nonce)
{
#if ENABLE_SPDM
  uint8_t tdi_state;
  uint32_t status;

  if ((spdm_ctx == NULL) || (session_id == 0u) ||
      (interface_id == NULL) || (start_nonce == NULL))
    return ACS_STATUS_ERR;

  status = val_spdm_send_pci_tdisp_start_interface(spdm_ctx,
                                                   session_id,
                                                   interface_id,
                                                   start_nonce);
  if (status != ACS_STATUS_PASS)
    return status;

  status = val_tdisp_get_interface_state(spdm_ctx,
                                         session_id,
                                         interface_id,
                                         &tdi_state);
  if (status != ACS_STATUS_PASS)
    return status;

  if (tdi_state != PCI_TDISP_INTERFACE_STATE_RUN)
  {
    val_print(ACS_PRINT_INFO, " TDISP: interface not RUN 0x%x", tdi_state);
    return ACS_STATUS_SKIP;
  }

  return ACS_STATUS_PASS;
#else
  (void)spdm_ctx;
  (void)session_id;
  (void)interface_id;
  (void)start_nonce;

  return ACS_STATUS_SKIP;
#endif
}

/**
  @brief  Open an SPDM session and move a TDI interface to RUN.

  @param  endpoint_bdf      TDI endpoint BDF.
  @param  spdm_ctx          Caller-owned SPDM context.
  @param  session_id_out    Output SPDM session identifier.
  @param  interface_id_out  Output TDISP interface identifier.

  @return ACS_STATUS_PASS if the TDI reached RUN. ACS_STATUS_SKIP when the TDI
          flow is unsupported or does not reach the required state.
**/
uint32_t
val_tdisp_establish_run(uint32_t endpoint_bdf,
                        val_spdm_context_t *spdm_ctx,
                        uint32_t *session_id_out,
                        pci_tdisp_interface_id_t *interface_id_out)
{
#if ENABLE_SPDM
  uint8_t nonce[PCI_TDISP_START_INTERFACE_NONCE_SIZE];
  uint32_t status;

  if ((spdm_ctx == NULL) || (session_id_out == NULL) || (interface_id_out == NULL))
    return ACS_STATUS_ERR;

  status = val_tdisp_lock_interface(endpoint_bdf,
                                    0u,
                                    spdm_ctx,
                                    session_id_out,
                                    interface_id_out,
                                    nonce,
                                    NULL,
                                    NULL);
  if (status != ACS_STATUS_PASS)
    return status;

  status = val_tdisp_start_locked_interface(spdm_ctx,
                                             *session_id_out,
                                             interface_id_out,
                                             nonce);
  if (status == ACS_STATUS_PASS)
    return ACS_STATUS_PASS;

  (void)val_spdm_send_pci_tdisp_stop_interface(spdm_ctx,
                                                *session_id_out,
                                                interface_id_out);
  (void)val_spdm_session_close(spdm_ctx, *session_id_out);
  *session_id_out = 0u;
  return status;
#else
  (void)endpoint_bdf;
  (void)spdm_ctx;
  (void)session_id_out;
  (void)interface_id_out;

  return ACS_STATUS_SKIP;
#endif
}

/**
  @brief  Stop a TDISP interface if still running, then close its SPDM session.

  @param  spdm_ctx      SPDM context.
  @param  session_id    SPDM session identifier.
  @param  interface_id  TDISP interface identifier.
  @param  tdi_in_error  Nonzero when the interface is already in ERROR and STOP
                        should not be sent.

  @return ACS_STATUS_PASS/SKIP/ERR from the session close path.
**/
uint32_t
val_tdisp_stop_if_needed(val_spdm_context_t *spdm_ctx,
                         uint32_t session_id,
                         const pci_tdisp_interface_id_t *interface_id,
                         uint32_t tdi_in_error)
{
#if ENABLE_SPDM
  if ((spdm_ctx == NULL) || (session_id == 0u) || (interface_id == NULL))
    return ACS_STATUS_PASS;

  if (tdi_in_error == 0u)
    (void)val_spdm_send_pci_tdisp_stop_interface(spdm_ctx, session_id, interface_id);

  return val_spdm_session_close(spdm_ctx, session_id);
#else
  (void)spdm_ctx;
  (void)session_id;
  (void)interface_id;
  (void)tdi_in_error;

  return ACS_STATUS_SKIP;
#endif
}

/**
  @brief  Close an active protected session to transition its TDI to ERROR.

  TDISP requires loss of the secure session while an interface is CONFIG_LOCKED
  or RUN to place that interface in ERROR. The session is no longer usable after
  this call; the caller must recover the endpoint through its normal reset path.

  @param  spdm_ctx    SPDM context owning the active session.
  @param  session_id  Active SPDM session identifier.

  @return ACS_STATUS_PASS when the session was closed successfully.
**/
uint32_t
val_tdisp_close_session_to_error(val_spdm_context_t *spdm_ctx,
                                 uint32_t session_id)
{
#if ENABLE_SPDM
  if ((spdm_ctx == NULL) || (session_id == 0u))
    return ACS_STATUS_ERR;

  return val_spdm_session_close(spdm_ctx, session_id);
#else
  (void)spdm_ctx;
  (void)session_id;

  return ACS_STATUS_SKIP;
#endif
}

/**
  @brief   Execute all TDISP compliance tests.

  @param   num_pe  Number of processing elements.
  @return  Consolidated status of the executed tests.
**/
uint32_t
val_rme_tdisp_execute_tests(uint32_t num_pe)
{
  uint32_t status;

  status = ACS_STATUS_SKIP;

  g_curr_module = 1 << TDISP_MODULE_ID;

  val_print(ACS_PRINT_ALWAYS, "\n\n*******************************************************\n", 0);
  status = val_execute_module_tests(TDISP_MODULE_ID,
                                    TDISP_MODULE_START,
                                    TDISP_MODULE_END,
                                    num_pe,
                                    status);

  return status;
}
