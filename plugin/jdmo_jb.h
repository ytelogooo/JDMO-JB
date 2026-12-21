#pragma once

#define JDMO_JB_VERSION "1.3.1"

/* Online sign-in: PSN stubs, passkey login and the JDMO game ticket (jdmo_npfix/). */
void npfix_start(void);
void npfix_stop(void);

/* Just Dance Controller pairing: DNS, setup page and pairing relay (jdpair/). */
void jdpair_start(void);
