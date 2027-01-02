# Upgrade and restoration

A new version of plung may require a different database schema. This guide describes how
plung upgrades the database, and how to restore an earlier version.

## Upgrade behavior

The database holds the number of its schema. At the start plung compares it
with its own:

- **The same**: nothing happens.
- **Older**: plung makes a backup, checks it, and then upgrades the database in
  one transaction. If the backup fails, there is no upgrade and plung does not
  start. If the upgrade fails or the machine stops in the middle of it, the
  database is as it was.
- **Newer**: plung refuses to start and leaves the database unchanged.

The backup is a complete copy next to the database, with the same permissions.
Its name says which schema it has, for example `data.db.backup-v1`; if that name
is taken, a number follows, as in `data.db.backup-v1-2`. plung never deletes a
backup. Delete old ones yourself when you no longer need them: a backup from
before a column was protected still holds the old plaintext of that column.

The first schema has number 1, and there is no other yet.

## Restore an earlier version

A database cannot be converted back to an earlier schema. Restore the backup instead:

1. Stop the daemon.
2. Move the database away. Keep it until you are sure that you do not need it.
   Move the files `data.db-wal` and `data.db-shm` with it, if they exist. They
   belong to the newer database and must not stay next to the restored one.
3. Copy the backup to the name of the database, keeping its owner and
   permissions: `cp -p data.db.backup-v1 data.db`.
4. Start the older version with the same master key.

**Everything written after the upgrade is lost**: rows, and also new keys,
changes of the policy and entries of the audit log. A column that was protected
only after the upgrade is in plaintext again.

plung cannot tell that a complete older copy of its database was put back,
because nothing outside the database records which copy is the current one.
Whoever can write to the directory of the database can do the same. Protect it
like the database itself.
