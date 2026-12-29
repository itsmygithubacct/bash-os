/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_PRIVCMD_LEGACY_H
#define BASHOS_PRIVCMD_LEGACY_H

#include <string.h>
#include "_bashos_auth_uapi.h"

/* Build EXEC_VERIFY from the current AUTHZ reply before clearing it.
   Only the callers issue ioctls and decide whether to ask again. */
static inline void
bos_privcmd_verify_request (struct bashos_auth_exec_verify_req *vr,
                            const struct bashos_auth_privcmd *r)
{
  memset (vr, 0, sizeof *vr);
  vr->size = sizeof *vr;
  vr->mode = r->mode;
  vr->caller_uid = r->caller_uid;
  vr->caller_gid = r->caller_gid;
  vr->target_uid = r->target_uid;
  vr->target_gid = r->target_gid;
  vr->policy_generation = r->policy_generation;
  vr->timeout_sec = r->timestamp_timeout;
  vr->policy_status = r->policy_status;
  memcpy (vr->request_digest, r->request_digest, sizeof vr->request_digest);
  memcpy (vr->normalized_policy_digest, r->normalized_policy_digest,
          sizeof vr->normalized_policy_digest);
}

/* Preserve the original request, including its blob pointers and digest.
   No decision, handle or other response field carries over to the next AUTHZ. */
static inline void
bos_privcmd_reset_response (struct bashos_auth_privcmd *r)
{
  r->decision = 0;
  r->env_policy = 0;
  r->timestamp_timeout = 0;
  r->policy_generation = 0;
  r->policy_status = 0;
  r->reserved0 = 0;
  r->audit_id = 0;
  memset (r->exec_token, 0, sizeof r->exec_token);
  memset (r->policy_digest, 0, sizeof r->policy_digest);
  memset (r->normalized_policy_digest, 0, sizeof r->normalized_policy_digest);
  memset (r->reason, 0, sizeof r->reason);
  r->handle_id = 0;
  r->handle_expires_sec = 0;
  memset (r->reserved, 0, sizeof r->reserved);
}

#endif
