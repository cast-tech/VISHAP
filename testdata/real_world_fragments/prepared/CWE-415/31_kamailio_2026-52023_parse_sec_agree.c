/*
 * Repo: kamailio/kamailio
 * Commit: 722c06b3efc53ccb369ce812c685c7d069508187
 * CVE: CVE-2026-52023
 * NVD CWE: CWE-415
 * Original file: src/modules/ims_registrar_pcscf/sec_agree.c
 * Original function: parse_sec_agree
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): An issue in kamailio v.6.1.1 and before allows a remote attacker to cause a denial of service via the ims_registrar_pcscf module, specifically the pcscf_save_pending/save_pending path and security-agreement parsing in sec_agree.c:parse_sec_agree()
 * Fix (changed lines, for reference):
 *   - 			shm_free(params->data.ipsec->ealg.s);
 *   - 			shm_free(params->data.ipsec->r_ealg.s);
 *   - 			shm_free(params->data.ipsec->ck.s);
 *   - 			shm_free(params->data.ipsec->alg.s);
 *   - 			shm_free(params->data.ipsec->r_alg.s);
 *   - 			shm_free(params->data.ipsec->ik.s);
 *   - 			shm_free(params->data.ipsec->prot.s);
 *   - 			shm_free(params->data.ipsec->mod.s);
 *   + 			if(params->data.ipsec->ealg.s)
 *   + 				shm_free(params->data.ipsec->ealg.s);
 *   + 			if(params->data.ipsec->r_ealg.s)
 *   + 				shm_free(params->data.ipsec->r_ealg.s);
 *   + 			if(params->data.ipsec->ck.s)
 *   + 				shm_free(params->data.ipsec->ck.s);
 *   + 			if(params->data.ipsec->alg.s)
 *   + 				shm_free(params->data.ipsec->alg.s);
 *   + 			if(params->data.ipsec->r_alg.s)
 *   + 				shm_free(params->data.ipsec->r_alg.s);
 *   + 			if(params->data.ipsec->ik.s)
 *   + 				shm_free(params->data.ipsec->ik.s);
 *   + 			if(params->data.ipsec->prot.s)
 *   + 				shm_free(params->data.ipsec->prot.s);
 *   + 			if(params->data.ipsec->mod.s)
 *   + 				shm_free(params->data.ipsec->mod.s);
 */
static security_t *parse_sec_agree(struct hdr_field *h)
{
	int i = 0;

	str name = {0, 0};
	str value = {0, 0};
	str mechanism_name = {0, 0};
	security_t *params = NULL;
	str body = h->body;

	trim_whitespaces(&body);

	// find mechanism name end
	for(i = 0; body.s[i] != ';' && i < body.len; i++)
		;

	mechanism_name.s = body.s;
	mechanism_name.len = i;

	if(strncasecmp(mechanism_name.s, "ipsec-3gpp", 10) != 0) {
		// unsupported mechanism
		LM_ERR("Unsupported mechanism: %.*s\n", STR_FMT(&mechanism_name));
		goto cleanup;
	}

	// allocate shm memory for security_t (it will be saved in contact)
	if((params = shm_malloc(sizeof(security_t))) == NULL) {
		SHM_MEM_ERROR_FMT(
				"for security_t parameters during sec-agree parsing\n");
		return NULL;
	}
	memset(params, 0, sizeof(security_t));

	if((params->sec_header.s = shm_malloc(h->name.len)) == NULL) {
		SHM_MEM_ERROR_FMT("for security_t sec_header parameter during "
						  "sec-agree parsing\n");
		goto cleanup;
	}
	memcpy(params->sec_header.s, h->name.s, h->name.len);
	params->sec_header.len = h->name.len;

	// allocate memory for ipsec_t in security_t
	params->data.ipsec = shm_malloc(sizeof(ipsec_t));
	if(!params->data.ipsec) {
		SHM_MEM_ERROR_FMT("for ipsec parameters during sec-agree parsing\n");
		goto cleanup;
	}
	memset(params->data.ipsec, 0, sizeof(ipsec_t));


	// set security type to IPSEC
	params->type = SECURITY_IPSEC;

	body.s = body.s + i + 1;
	body.len = body.len - i - 1;

	// get the rest of the parameters
	i = 0;
	while(i <= body.len) {
		//look for end of buffer or parameter separator
		if(i == body.len || body.s[i] == ';') {
			if(name.len) {
				// if(name.len) => a param name is parsed
				// and now i points to the end of its value
				value.s = body.s;
				value.len = i;
			}
			//else - name is not read but there is a value
			//so there is some error - skip ahead
			body.s = body.s + i + 1;
			body.len = body.len - i - 1;

			i = 0;

			if(name.len && value.len) {
				if(process_sec_agree_param(name, value, params->data.ipsec)) {
					goto cleanup;
				}
			}
			//else - something's wrong. Ignore!

			//processing is done - reset
			name.len = 0;
			value.len = 0;
		}
		//look for param=value separator
		else if(body.s[i] == '=') {
			name.s = body.s;
			name.len = i;

			//position saved - skip ahead
			body.s = body.s + i + 1;
			body.len = body.len - i - 1;

			i = 0;
		}
		//nothing interesting - move on
		else {
			i++;
		}
	}

	return params;

cleanup:
	// The same piece of code also lives in modules/ims_usrloc_pcscf/pcontact.c
	// Function - free_security()
	// Keep them in sync!
	if(params) {
		shm_free(params->sec_header.s);
		shm_free(params->data.ipsec);
		if(params->type == SECURITY_IPSEC && params->data.ipsec) {
			shm_free(params->data.ipsec->ealg.s);
			shm_free(params->data.ipsec->r_ealg.s);
			shm_free(params->data.ipsec->ck.s);
			shm_free(params->data.ipsec->alg.s);
			shm_free(params->data.ipsec->r_alg.s);
			shm_free(params->data.ipsec->ik.s);
			shm_free(params->data.ipsec->prot.s);
			shm_free(params->data.ipsec->mod.s);
			shm_free(params->data.ipsec);
		}

		shm_free(params);
	}

	return NULL;
}
