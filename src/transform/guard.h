/* What SQLite reports about client statements, see guard.c. */
#ifndef PLUNG_GUARD_H
#define PLUNG_GUARD_H

#include <plung/plung_db.h>
#include <plung/plung_policy.h>
#include <plung/plung_statement.h>

#include "statement_impl.h"

/* Attach the authorizer and, for the writer, the row check. */
int plung_guard_install(plung_dbconn_t *conn, plung_db_role_t role);
/* Start a record of what the next compilation touches. */
void plung_guard_begin(guard_t *guard, const plung_policy_t *policy);

#endif /* PLUNG_GUARD_H */
