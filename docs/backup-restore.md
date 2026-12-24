# Offline backup and restore

`nx4 backup SOURCE DESTINATION` and `nx4 restore BACKUP DESTINATION` copy a
verified V2 database to a new path. Restore does not replace an existing
destination and does not migrate the file format. These commands are offline;
stop the server and other database users first.

## Contract

- The source must be a regular, non-symlink V2 file. NX4 obtains its exclusive
  operating-system lock and verifies both checksummed headers, every committed
  frame, and the exact file length. A busy, corrupt, incompatible, or
  incomplete source is rejected without repair or truncation.
- The destination must not exist. Existing files, hard links, symlinks,
  dangling symlinks, and other path entries are refused.
- A private staging directory is created beside the destination. The copy is
  performed in fixed 64 KiB chunks, verified, synchronized, and atomically
  published without replacing a late destination.
- The staged file starts with mode `0600`; copied permissions are narrowed to
  the source owner permission bits and group/other bits are not copied.
- A failure before publication leaves the destination absent and removes the
  owned stage when possible. A hard process kill can leave a hidden private
  staging directory. If publication succeeded but a later sync reports an
  error, inspect the destination before retrying.
- This uses a trusted local destination parent and filesystem. It does not
  claim protection from a hostile same-UID process, filesystem corruption, or
  every power-loss/device-cache behavior.

The database file is copied exactly. Auth configuration and tokens are not
included. After restoring to a new path, make a separate protected auth file
bound to that path before starting the service. The server must remain stopped
while backup or restore runs.

Example:

```sh
nx4 backup /var/lib/nx4/data.nx4 /var/lib/nx4/backups/data.nx4
nx4 restore /var/lib/nx4/backups/data.nx4 /var/lib/nx4/restored/data.nx4
nx4 /var/lib/nx4/restored/data.nx4 verify
```

Use a private parent directory owned by the service account. Backups are not
encrypted, uploaded, scheduled, or retained automatically. Protect them with
the host's access controls and keep them on trusted storage.
