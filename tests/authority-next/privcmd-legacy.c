/* SPDX-License-Identifier: MIT */
/* Guest-only, in-memory checks for the legacy AUTHZ exchange. */
#include "../../loadables/common/privcmd-legacy.h"
#include <errno.h>
#include <stddef.h>
#include <stdio.h>

#define CHECK(expr) do { if (!(expr)) { \
  fprintf (stderr, "FAIL line %d: %s\n", __LINE__, #expr); return 1; \
} } while (0)

int
main (void)
{
  struct bashos_auth_privcmd r, before, cleared;
  struct bashos_auth_exec_verify_req vr, expected;

  /* Distinct inputs expose swapped fields. Fill unused bytes too, so copying
     extra fields or leaving stale output in a reused buffer is visible. */
  memset (&r, 0xa5, sizeof r);
  r.mode = BASHOS_AUTH_PRIVCMD_MODE_SUDOEDIT;
  r.caller_uid = 101;
  r.caller_gid = 102;
  r.target_uid = 103;
  r.target_gid = 104;
  r.policy_generation = 105;
  r.timestamp_timeout = 106;
  r.policy_status = 107;
  memset (r.request_digest, 0x36, sizeof r.request_digest);
  memset (r.normalized_policy_digest, 0x72, sizeof r.normalized_policy_digest);
  memcpy (&before, &r, sizeof before);

  memset (&expected, 0, sizeof expected);
  expected.size = sizeof expected;
  expected.mode = BASHOS_AUTH_PRIVCMD_MODE_SUDOEDIT;
  expected.caller_uid = 101;
  expected.caller_gid = 102;
  expected.target_uid = 103;
  expected.target_gid = 104;
  expected.policy_generation = 105;
  expected.timeout_sec = 106;
  expected.policy_status = 107;
  memset (expected.request_digest, 0x36, sizeof expected.request_digest);
  memset (expected.normalized_policy_digest, 0x72, sizeof expected.normalized_policy_digest);

  memset (&vr, 0xcc, sizeof vr);
  errno = EIO;
  bos_privcmd_verify_request (&vr, &r);
  CHECK (errno == EIO);
  CHECK (memcmp (&vr, &expected, sizeof vr) == 0);
  CHECK (memcmp (&r, &before, sizeof r) == 0);

  /* The UAPI response starts at decision. Check every byte on both sides
     of the boundary, including both ends of the reserved tail. */
  memset (&cleared, 0, sizeof cleared);
  memcpy (&cleared, &before, offsetof (struct bashos_auth_privcmd, decision));
  bos_privcmd_reset_response (&r);
  CHECK (errno == EIO);
  CHECK (memcmp (&r, &cleared, sizeof r) == 0);
  bos_privcmd_reset_response (&r);
  CHECK (memcmp (&r, &cleared, sizeof r) == 0);
  puts ("legacy privcmd bookkeeping passed");
  return 0;
}
