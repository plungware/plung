/*
 * Platform half of plung_db.h: files with the right permissions, and path
 * names in the encoding SQLite expects. Implemented by db_file_posix.c and
 * db_file_win.c.
 */
#ifndef PLUNG_DB_FILE_H
#define PLUNG_DB_FILE_H

/* The path as UTF-8, or NULL. Free it with plung_free(). */
char *plung_db_path_utf8(const char *path);

#endif /* PLUNG_DB_FILE_H */
