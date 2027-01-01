/* Replaces the functions of plung_alloc.h in one test program by ones that count
 * what is in use. SQLite counts its own memory. */
#ifndef PLUNG_COUNTING_ALLOC_H
#define PLUNG_COUNTING_ALLOC_H

#include <stddef.h>

/* Bytes that plung has in use now. */
size_t pf_alloc_used(void);
/* Start measuring the peak again, from what is in use now. */
void pf_alloc_reset_peak(void);
size_t pf_alloc_peak(void);

#endif /* PLUNG_COUNTING_ALLOC_H */
