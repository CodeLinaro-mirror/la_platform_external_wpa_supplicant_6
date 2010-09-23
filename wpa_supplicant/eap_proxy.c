/*
 * Copyright (c) 2010, Code Aurora Forum. All rights reserved.

 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *  * Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above
 *    copyright notice, this list of conditions and the following
 *    disclaimer in the documentation and/or other materials provided
 *    with the distribution.
 *  * Neither the name of Code Aurora Forum, Inc. nor the names of its
 *    contributors may be used to endorse or promote products derived
 *    from this software without specific prior written permission.

 * THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 * OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 * IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/* ALL QMI EAP functionality */
#ifdef SIM_AKA_QUALCOMM

#include "includes.h"
#include "common.h"
#include "eap_proxy.h"

static void eap_proxy_eapol_sm_set_bool(eap_proxy_sm *sm,
			 enum eapol_bool_var var, Boolean value);
static Boolean eap_proxy_eapol_sm_get_bool(eap_proxy_sm *sm,
					enum eapol_bool_var var);

/* Call-back function to process an authenticationr result indication from
 * QMI EAP service */
static void handle_qmi_eap_ind(int userHandle, qmi_service_id_type serviceId,
			void *userData, qmi_eap_indication_id_type indId,
					qmi_eap_indication_data_type *indData);

static void handle_qmi_resp_timeout(void *eloop_ctx, void *timeout_ctx);

/* Call-back function to process an EAP response from QMI EAP service */
static void handle_qmi_eap_reply(int userHandle, qmi_service_id_type serviceId,
			int sysErrCode, int qmiErrCode, void *userData,
	qmi_eap_async_rsp_id_type rspId, qmi_eap_async_rsp_data_type *rspData);

static u8 *eap_proxy_getKey(eap_proxy_sm *eap_proxy);
static eap_proxy_status eap_proxy_qmi_response_wait(eap_proxy_sm *eap_proxy);
static int eap_proxy_is_state_changed(eap_proxy_sm *sm);
static  eap_proxy_status eap_proxy_process(eap_proxy_sm  *eap_proxy,
					u8 *eapReqData, int eapReqDataLen);

static void dump_buff(u8 *buff, int len);
#ifdef CONFIG_CTRL_IFACE
static const char *eap_proxy_sm_state_txt(int state);
#endif /* CONFIG_CTRL_IFACE */
static void eap_proxy_build_identity(eap_proxy_sm *eap_proxy, u8 id);

/* Call-back function to process QMI system events */
void handle_qmi_sys_events(qmi_sys_event_type  eventId,
  qmi_sys_event_info_type *eventInfo, void *userData)
{

/*  Based on the qmi sys events we need to update our qmi and eap states.*/
	wpa_printf(MSG_INFO, "handleQmiSysEvent\n");
	wpa_printf(MSG_INFO, "Event Id=%d;\n", eventId);
}

eap_proxy_sm *eap_proxy_init(void *eapol_ctx, struct eapol_callbacks *eapol_cb)
{
	int qmiErrorCode;
	int qmiRetCode;
	eap_proxy_sm *eap_proxy;

	eap_proxy =  os_malloc(sizeof(eap_proxy_sm));
	if (NULL == eap_proxy) {
		wpa_printf(MSG_ERROR, "Error memory alloc  for eap_proxy"
						 "eap_proxy_init \n");
		return NULL;
	}

	eap_proxy->ctx = eapol_ctx;
	eap_proxy->eapol_cb = eapol_cb;
	eap_proxy->proxy_state = EAP_PROXY_INITIALIZE;
	eap_proxy->qmi_state = QMI_STATE_IDLE;
	eap_proxy->key = NULL;
	eap_proxy->iskey_valid = FALSE;
	eap_proxy->is_state_changed = FALSE;
	eap_proxy->isEap = FALSE;
	eap_proxy->eap_type = EAP_TYPE_NONE;

	/* initialize QMI */
	qmiRetCode = qmi_init(handle_qmi_sys_events, NULL);
	if (QMI_NO_ERR != qmiRetCode) {
		wpa_printf(MSG_ERROR, "Error in qmi_init\n");
		os_free(eap_proxy);
		return NULL;
	}

	/* initialize the QMI connection */
	qmiRetCode = qmi_dev_connection_init(QMI_PORT_RMNET_1, &qmiErrorCode);
	if (QMI_NO_ERR != qmiRetCode) {
		wpa_printf(MSG_ERROR, "Error in qmi_connection_init\n");
		os_free(eap_proxy);
		return NULL;
	}

	/* initialize the QMI EAP Service */
	eap_proxy->qmihandle = qmi_eap_srvc_init_client(QMI_PORT_RMNET_1,
		&handle_qmi_eap_ind, eap_proxy, &qmiErrorCode);

	if (0 > eap_proxy->qmihandle) {
		wpa_printf(MSG_ERROR, "Unable to initialize service client;"
					 " error_ret=%d; error_code=%d\n",
					eap_proxy->qmihandle, qmiErrorCode);
		os_free(eap_proxy);
		return NULL;
	}
	qmiRetCode = qmi_eap_auth_start_eap_session(eap_proxy->qmihandle,
			QMI_EAP_METHOD_MASK_UNSET, &qmiErrorCode);
	if (QMI_NO_ERR != qmiRetCode) {
		wpa_printf(MSG_ERROR, "Unable to initialize start EAP session;"
			 " error_ret=%d; error_code=%d\n",
			 qmiRetCode, qmiErrorCode);
		os_free(eap_proxy);
		return NULL;
	}

	eap_proxy->proxy_state = EAP_PROXY_IDLE;
	eap_proxy_eapol_sm_set_bool(eap_proxy, EAPOL_eapSuccess, FALSE);
	eap_proxy_eapol_sm_set_bool(eap_proxy, EAPOL_eapFail, FALSE);
	eap_proxy_eapol_sm_set_bool(eap_proxy, EAPOL_eapRestart, FALSE);
	eap_proxy_eapol_sm_set_bool(eap_proxy, EAPOL_eapResp, FALSE);
	eap_proxy_eapol_sm_set_bool(eap_proxy, EAPOL_eapNoResp, FALSE);

	return eap_proxy;
}


void eap_proxy_deinit(eap_proxy_sm *eap_proxy)
{
	int qmiRetCode;
	int qmiErrorCode;

	if (NULL == eap_proxy)
		return;

	eap_proxy->proxy_state = EAP_PROXY_DISABLED;
	/* end the current EAP session */
	qmiRetCode = qmi_eap_auth_end_eap_session(eap_proxy->qmihandle,
								 &qmiErrorCode);
	if (QMI_NO_ERR != qmiRetCode) {
		wpa_printf(MSG_ERROR, "Unable to end the EAP session;"
				 " error_ret=%d; error_code=%d\n",
				 qmiRetCode, qmiErrorCode);
	} else {
		wpa_printf(MSG_ERROR, "Ended the QMI EAP session\n");
	}
	if (NULL != eap_proxy->key)
		os_free(eap_proxy->key);

	eap_proxy->iskey_valid = FALSE;
	eap_proxy->is_state_changed = FALSE;

	os_free(eap_proxy);
	eap_proxy = NULL;
	wpa_printf(MSG_INFO, "eap_proxy Deinitialzed\n");
}



/* Call-back function to process an authentication result indication
*  from QMI EAP service */
static void handle_qmi_eap_ind
(
	int userHandle, qmi_service_id_type serviceId,
	void *userData, qmi_eap_indication_id_type indId,
	qmi_eap_indication_data_type *indData
)
{
	eap_proxy_sm *sm = (eap_proxy_sm *)userData;

	if (NULL == sm || (QMI_EAP_SERVICE != serviceId)) {
		wpa_printf(MSG_ERROR, "Bad param: serviceId=%d\n", serviceId);
		return;
	}

	if (sm->qmihandle != userHandle) {
		wpa_printf(MSG_ERROR, "User handle is invalid: cached=%d;"
				" given=%d\n", sm->qmihandle, userHandle);
		return;
	}

	switch (indId) {
	case QMI_EAP_SRVC_INVALID_IND_MSG:
		sm->srvc_result = EAP_PROXY_QMI_SRVC_FAILURE;
		break;

	case QMI_EAP_SRVC_SESSION_RESULT_IND_MSG:
		if (NULL != indData) {
			sm->srvc_result = EAP_PROXY_QMI_SRVC_SUCCESS;
		} else {
			wpa_printf(MSG_ERROR, "Receving a NULL auth result\n");
			sm->srvc_result = EAP_PROXY_QMI_SRVC_FAILURE;
		}
		break;

	default:
		wpa_printf(MSG_ERROR, "An unexpected indication Id=%d"
							" is given\n", indId);
	break;
	}
	return;
}


static void handle_qmi_resp_timeout(void *eloop_ctx, void *timeout_ctx)
{
	eap_proxy_sm *eap_proxy = (eap_proxy_sm *)timeout_ctx;
	wpa_printf(MSG_ERROR, "handle_qmi_resp_timeout\n");
	eap_proxy->qmi_state = QMI_STATE_RESP_TIME_OUT;

}


/* Call-back function to process an EAP response from QMI EAP service */
static void handle_qmi_eap_reply(
	int userHandle, qmi_service_id_type serviceId, int sysErrCode,
	int qmiErrCode, void *userData, qmi_eap_async_rsp_id_type rspId,
	qmi_eap_async_rsp_data_type *rspData
)
{
	eap_proxy_sm *eap_proxy = (eap_proxy_sm *)userData;
	u8 *resp_data;
	u32 length;

	if (QMI_STATE_RESP_PENDING == eap_proxy->qmi_state) {
		/*First Cancel the Timer*/
		eloop_cancel_timeout(handle_qmi_resp_timeout, NULL, eap_proxy);

		if (NULL == eap_proxy || QMI_EAP_SERVICE != serviceId ||
				QMI_EAP_SEND_EAP_PKT_RSP_ID != rspId) {
			wpa_printf(MSG_ERROR, "Bad Param: serviceId=%d;"
				 " rspId=%d\n", serviceId, rspId);
			eap_proxy->qmi_state = QMI_STATE_RESP_TIME_OUT;
			return;
		}

		if (eap_proxy->qmihandle != userHandle) {
			wpa_printf(MSG_ERROR, "User handle is invalid:"
				 " cached=%d; given=%d\n", eap_proxy->qmihandle,
								 userHandle);
			eap_proxy->qmi_state = QMI_STATE_RESP_TIME_OUT;
			return;
		}

		if (QMI_NO_ERR != sysErrCode) {
			wpa_printf(MSG_ERROR, "An error is encountered with"
				" the request: sysErrorCode=%d; qmiErrCode=%d\n",
							sysErrCode, qmiErrCode);
			eap_proxy->qmi_state = QMI_STATE_RESP_TIME_OUT;
			return;
		}

		if (NULL == rspData) {
			wpa_printf(MSG_ERROR, "Response data is NULL\n");
			eap_proxy->qmi_state = QMI_STATE_RESP_TIME_OUT;
			return;
		}

		/* ensure the reply packet exists  */
		if (!rspData->eap_send_pkt_resp.resp_data) {
			wpa_printf(MSG_ERROR, "Reply packet is NULL\n");
			eap_proxy->qmi_state = QMI_STATE_RESP_TIME_OUT;
			return;
		}

		length = rspData->eap_send_pkt_resp.length;
		eap_proxy->qmi_resp_data.eap_send_pkt_resp.length = length;
/* allocate a buffer to store the response data; size is EAP resp len field */
		eap_proxy->qmi_resp_data.eap_send_pkt_resp.resp_data =
				os_malloc(rspData->eap_send_pkt_resp.length);

		resp_data =
		(u8 *)eap_proxy->qmi_resp_data.eap_send_pkt_resp.resp_data;

		if (NULL == resp_data) {
			wpa_printf(MSG_ERROR, "Unable to allocate memory for"
							 " reply packet\n");
			eap_proxy->qmi_state = QMI_STATE_RESP_TIME_OUT;
			return;
		}

		/* copy the response data to the allocated buffer */
		os_memcpy(resp_data,
			 rspData->eap_send_pkt_resp.resp_data, length);
		eap_proxy->qmi_state = QMI_STATE_RESP_RECEIVED;

		dump_buff(resp_data, length);

	}
	return;
}


static  eap_proxy_status eap_proxy_process(eap_proxy_sm  *eap_proxy,
					u8 *eapReqData, int eapReqDataLen)
{

	int qmiErrorCode;
	struct eap_hdr *hdr;
	eap_proxy_status proxy_status = EAP_PROXY_SUCCESS;

	if (eap_proxy->qmi_state != QMI_STATE_IDLE) {
		wpa_printf(MSG_ERROR, "Error in QMI state=%d\n",
					 eap_proxy->qmi_state);
		return EAP_PROXY_FAILURE;
	}
	hdr = (struct eap_hdr *)eapReqData;
	if ((EAP_CODE_REQUEST == hdr->code) &&
		(EAP_TYPE_IDENTITY == eapReqData[4])) {
		eap_proxy_build_identity(eap_proxy, hdr->identifier);
		eap_proxy_eapol_sm_set_bool(eap_proxy, EAPOL_eapResp, TRUE);
		eap_proxy->proxy_state = EAP_PROXY_IDENTITY;
		eap_proxy_eapol_sm_set_bool(eap_proxy, EAPOL_eapReq, FALSE);
		eap_proxy->is_state_changed = TRUE;
		return EAP_PROXY_SUCCESS;
	}

	eap_proxy->qmi_state = QMI_STATE_RESP_PENDING;
	eap_proxy->proxy_state = EAP_PROXY_SEND_RESPONSE;
	eap_proxy->qmiTransactionId = qmi_eap_auth_send_eap_packet(
			eap_proxy->qmihandle, &handle_qmi_eap_reply,
			eap_proxy, eapReqData, eapReqDataLen, &qmiErrorCode);
	if (0 <= eap_proxy->qmiTransactionId) {
		switch (hdr->code) {
		case EAP_CODE_SUCCESS:
			eap_proxy->proxy_state = EAP_PROXY_AUTH_SUCCESS;
			eap_proxy_getKey(eap_proxy);
			eap_proxy_eapol_sm_set_bool(eap_proxy,
					 EAPOL_eapSuccess, TRUE);
	/*
	 * RFC 4137 does not clear eapReq here, but this seems to be required
	 * to avoid processing the same request twice when state machine is
	 * initialized.
	 */
			eap_proxy_eapol_sm_set_bool(eap_proxy,
							EAPOL_eapReq, FALSE);

	/*
	 * RFC 4137 does not set eapNoResp here, but this seems to be required
	 * to get EAPOL Supplicant backend state machine into SUCCESS state. In
	 * addition, either eapResp or eapNoResp is required to be set after
	 * processing the received EAP frame.
	 */
			eap_proxy_eapol_sm_set_bool(eap_proxy,
						EAPOL_eapNoResp, TRUE);

			eap_proxy->is_state_changed = TRUE;
			/* Retrieve the keys  and store*/
			break;

		case EAP_CODE_FAILURE:
			eap_proxy->proxy_state = EAP_PROXY_AUTH_FAILURE;
			eap_proxy_eapol_sm_set_bool(eap_proxy,
						EAPOL_eapFail, TRUE);

	/*
	 * RFC 4137 does not clear eapReq here, but this seems to be required
	 * to avoid processing the same request twice when state machine is
	 * initialized.
	*/
			eap_proxy_eapol_sm_set_bool(eap_proxy,
						EAPOL_eapReq, FALSE);

	/*
	 * RFC 4137 does not set eapNoResp here. However, either eapResp or
	 * eapNoResp is required to be set after processing the received EAP
	 * frame.
	 */
			eap_proxy_eapol_sm_set_bool(eap_proxy,
						EAPOL_eapNoResp, TRUE);

			eap_proxy->is_state_changed = TRUE;
			break;

		case EAP_CODE_REQUEST:
			if (EAP_PROXY_SUCCESS !=
				eap_proxy_qmi_response_wait(eap_proxy)) {
				eap_proxy->proxy_state = EAP_PROXY_DISCARD;
				eap_proxy_eapol_sm_set_bool(eap_proxy,
							EAPOL_eapNoResp, TRUE);
				return EAP_PROXY_FAILURE;
			} else {
				eap_proxy_eapol_sm_set_bool(eap_proxy,
							EAPOL_eapResp, TRUE);
				eap_proxy->proxy_state =
						EAP_PROXY_SEND_RESPONSE;
			}

			eap_proxy_eapol_sm_set_bool(eap_proxy,
						EAPOL_eapReq, FALSE);
			eap_proxy->is_state_changed = TRUE;
			break;

		default:
			wpa_printf(MSG_ERROR, "Error in sending EAP packet;"
					 " error_code=%d\n", qmiErrorCode);
			eap_proxy->proxy_state = EAP_PROXY_DISCARD;
			eap_proxy_eapol_sm_set_bool(eap_proxy,
				EAPOL_eapNoResp, TRUE);
			return EAP_PROXY_FAILURE;
		}
	} else {
		wpa_printf(MSG_ERROR, "Error in sending EAP packet;"
					 " error_code=%d\n", qmiErrorCode);
		eap_proxy->proxy_state = EAP_PROXY_DISCARD;
		eap_proxy_eapol_sm_set_bool(eap_proxy, EAPOL_eapNoResp, TRUE);
		return EAP_PROXY_FAILURE;
	}

	return EAP_PROXY_SUCCESS;
}



static u8 *eap_proxy_getKey(eap_proxy_sm *eap_proxy)
{
	int qmiErrorCode;
	int qmiRetCode;

	if (NULL == eap_proxy->key)
		eap_proxy->key = os_malloc(EAP_PROXY_KEYING_DATA_LEN);

	if (NULL == eap_proxy->key)
		return NULL;

	qmiRetCode = qmi_eap_auth_get_session_keys(eap_proxy->qmihandle,
		eap_proxy->key, EAP_PROXY_KEYING_DATA_LEN, &qmiErrorCode);

	/* see if the MSK is acquired successfully */
	if (QMI_NO_ERR != qmiRetCode) {
		wpa_printf(MSG_ERROR, "Unable to get session keys;"
				 " qmiErrorCode=%d", qmiErrorCode);
		os_free(eap_proxy->key);
		return NULL;
	}
	eap_proxy->iskey_valid = TRUE;
	eap_proxy->proxy_state = EAP_PROXY_AUTH_SUCCESS;

	return eap_proxy->key;
}

/**
 * eap_key_available - Get key availability (eapKeyAvailable variable)
 * @sm: Pointer to EAP state machine allocated with eap_sm_init()
 * Returns: 1 if EAP keying material is available, 0 if not
 */
int eap_proxy_key_available(eap_proxy_sm *sm)
{
	return  sm ? sm->iskey_valid : 0;
}

/**
 * eap_key_available - Get key availability (eapKeyAvailable variable)
 * @sm: Pointer to EAP state machine allocated with eap_sm_init()
 * Returns: 1 if EAP keying material is available, 0 if not
 */
static int eap_proxy_is_state_changed(eap_proxy_sm *sm)
{
	if (NULL == sm)
		return 0;

	if (TRUE == sm->is_state_changed) {
		sm->is_state_changed = FALSE;
		return 1;
	} else {
		return 0;
	}
}


/**
 * eap_get_eapKeyData - Get master session key (MSK) from EAP state machine
 * @sm: Pointer to EAP state machine allocated with eap_sm_init()
 * @len: Pointer to variable that will be set to number of bytes in the key
 * Returns: Pointer to the EAP keying data or %NULL on failure
 *
 * Fetch EAP keying material (MSK, eapKeyData) from the EAP state machine. The
 * key is available only after a successful authentication. EAP state machine
 * continues to manage the key data and the caller must not change or free the
 * returned data.
 */
const u8 *eap_proxy_get_eapKeyData(eap_proxy_sm *sm, size_t *len)
{
	if (sm == NULL || sm->key == NULL) {
		*len = 0;
		return NULL;
	}

	*len = EAP_PROXY_KEYING_DATA_LEN;
	return sm->key;
}

/**
 * eap_get_eapKeyData - Get EAP response data
 * @sm: Pointer to EAP state machine allocated with eap_sm_init()
 * @len: Pointer to variable that will be set to the length of the response
 * Returns: Pointer to the EAP response (eapRespData) or %NULL on failure
 *
 * Fetch EAP response (eapRespData) from the EAP state machine. This data is
 * available when EAP state machine has processed an incoming EAP request. The
 * EAP state machine does not maintain a reference to the response after this
 * function is called and the caller is responsible for freeing the data.
 */
u8 *eap_proxy_get_eapRespData(eap_proxy_sm *eap_proxy, size_t *len)
{
	u8 *resp;
	if (NULL == eap_proxy) {
		*len = 0;
		return NULL;
	}

	if (NULL == eap_proxy->qmi_resp_data.eap_send_pkt_resp.resp_data) {
		*len = 0;
		return NULL;
	}

	resp = eap_proxy->qmi_resp_data.eap_send_pkt_resp.resp_data;
	*len = eap_proxy->qmi_resp_data.eap_send_pkt_resp.length;
	eap_proxy->qmi_resp_data.eap_send_pkt_resp.resp_data = NULL;
	eap_proxy->qmi_resp_data.eap_send_pkt_resp.length = 0;

	return resp;
}


static eap_proxy_status eap_proxy_qmi_response_wait(eap_proxy_sm *eap_proxy)
{

	eloop_register_timeout(0, QMI_RESP_TIME_OUT, handle_qmi_resp_timeout,
				     NULL, eap_proxy);
	do {
		os_sleep(0, 2000);

		if ((QMI_STATE_RESP_RECEIVED == eap_proxy->qmi_state) ||
		   (QMI_STATE_RESP_TIME_OUT == eap_proxy->qmi_state))
			break;
	} while (1);

	if (QMI_STATE_RESP_TIME_OUT == eap_proxy->qmi_state) {
		eloop_cancel_timeout(handle_qmi_resp_timeout, NULL, eap_proxy);
		wpa_printf(MSG_ERROR, "QMI state Response Time out\n");
		eap_proxy->proxy_state = EAP_PROXY_DISCARD;
		return EAP_PROXY_FAILURE;
	}
	eap_proxy->qmi_state = QMI_STATE_IDLE;
	return EAP_PROXY_SUCCESS;
}


static void eap_proxy_eapol_sm_set_bool(eap_proxy_sm *sm,
			enum eapol_bool_var var, Boolean value)
{
	sm->eapol_cb->set_bool(sm->ctx, var, value);
}


static Boolean eap_proxy_eapol_sm_get_bool(eap_proxy_sm *sm,
			 enum eapol_bool_var var)
{
	return  sm->eapol_cb->get_bool(sm->ctx, var);
}


int eap_proxy_sm_step(eap_proxy_sm *sm)
{
	if ((EAP_PROXY_IDLE == sm->proxy_state) && (TRUE == sm->isEap))
		eap_proxy_eapol_sm_set_bool(sm, EAPOL_eapRestart, FALSE);

	if ((sm->proxy_state != EAP_PROXY_INITIALIZE) &&
				 (sm->proxy_state != EAP_PROXY_DISABLED)) {
		if (TRUE == sm->isEap) {
			eap_proxy_process(sm, sm->eapReqData,
						 sm->eapReqDataLen);
			sm->isEap = FALSE;
		}
	}
	return eap_proxy_is_state_changed(sm);
}


eap_proxy_status eap_proxy_packet_update(eap_proxy_sm  *eap_proxy,
				u8 *eapReqData, int eapReqDataLen)
{
	eap_proxy->eapReqData = eapReqData;
	eap_proxy->eapReqDataLen = eapReqDataLen;
	eap_proxy->isEap = TRUE;
	return EAP_PROXY_SUCCESS;
}


static void dump_buff(u8 *buff, int len)
{
	int i ;

	wpa_printf(MSG_DEBUG, "----QMI EAP Buffer----\n");
	for (i = 0; i < len; i++) {
		if (0 == i%8)
			wpa_printf(MSG_DEBUG, " \n");
		wpa_printf(MSG_DEBUG, "0x%x  ", buff[i]);
	}
	return;
}

static void eap_proxy_build_identity(eap_proxy_sm *eap_proxy, u8 id)
{
	struct eap_hdr *resp;
	u8 *pos;
	char identity[] = "anonymous";
	unsigned int len;

	len = sizeof(struct eap_hdr) + 1 + sizeof(identity) - 1;

	resp = os_malloc(len);
	if (resp == NULL)
		return ;

	resp->code = EAP_CODE_RESPONSE;
	resp->identifier = id;
	resp->length = host_to_be16(len);
	pos = (u8 *)(resp + 1);
	*pos++ = EAP_TYPE_IDENTITY;
	os_memcpy(pos, identity, sizeof(identity)-1);
	eap_proxy->qmi_resp_data.eap_send_pkt_resp.resp_data = (u8 *)resp;
	eap_proxy->qmi_resp_data.eap_send_pkt_resp.length = len;
	return;
}



#ifdef CONFIG_CTRL_IFACE

/**
 * eap_proxyl_sm_get_status - Get EAP state machine status
 * @sm: Pointer to EAP state machine allocated with eap_sm_init()
 * @buf: Buffer for status information
 * @buflen: Maximum buffer length
 * @verbose: Whether to include verbose status information
 * Returns: Number of bytes written to buf.
 *
 * Query EAP state machine for status information. This function fills in a
 * text area with current status information from the EAPOL state machine. If
 * the buffer (buf) is not large enough, status information will be truncated
 * to fit the buffer.
 */
int eap_proxy_sm_get_status(eap_proxy_sm *sm, char *buf, size_t buflen,
								int verbose) {
	int len, ret;

	if (sm == NULL)
		return 0;

	len = os_snprintf(buf, buflen, "EAP state=%s\n",
			  eap_proxy_sm_state_txt(sm->proxy_state));
	if (len < 0 || (size_t)len >= buflen)
		return 0;

	if (sm->eap_type != EAP_TYPE_NONE) {
		char name[8] = "Unknown";

	if (sm->eap_type == EAP_TYPE_SIM)
		os_strncpy(name, "SIM", 4);
	else if (sm->eap_type == EAP_TYPE_AKA)
		os_strncpy(name, "AKA", 4);

		ret = os_snprintf(buf + len, buflen - len,
				"selectedMethod=%d (EAP-%s)\n",
					sm->eap_type, name);
		if (ret < 0 || (size_t)ret >= buflen - len)
			return len;
		len += ret;
	}

	return len;
}


static const char *eap_proxy_sm_state_txt(int state)
{
	switch (state) {
	case EAP_PROXY_INITIALIZE:
		return "INITIALIZE";
	case EAP_PROXY_DISABLED:
		return "DISABLED";
	case EAP_PROXY_IDLE:
		return "IDLE";
	case EAP_PROXY_RECEIVED:
		return "RECEIVED";
	case EAP_PROXY_GET_METHOD:
		return "GET_METHOD";
	case EAP_PROXY_METHOD:
		return "METHOD";
	case EAP_PROXY_SEND_RESPONSE:
		return "SEND_RESPONSE";
	case EAP_PROXY_DISCARD:
		return "DISCARD";
	case EAP_PROXY_IDENTITY:
		return "IDENTITY";
	case EAP_PROXY_NOTIFICATION:
		return "NOTIFICATION";
	case EAP_PROXY_RETRANSMIT:
		return "RETRANSMIT";
	case EAP_PROXY_AUTH_SUCCESS:
		return "SUCCESS";
	case EAP_PROXY_AUTH_FAILURE:
		return "FAILURE";
	default:
		return "UNKNOWN";
	}
}
#endif /* CONFIG_CTRL_IFACE */
#endif /* SIM_AKA_QUALCOMM */

