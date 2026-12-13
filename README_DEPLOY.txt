SCRAPY XITER | RESELLER PORTAL - deploy notes

Required environment variables:
  FFGLORY_API_KEY   your FFGlory account API key (required for every Glory action)
  ADMIN1_USER       first admin username   (default: SCRAPY XITER)
  ADMIN1_PASS       first admin password   (required; no default)
  ADMIN2_USER       second admin username  (default: ShadowXcheatZz)
  ADMIN2_PASS       second admin password  (required; no default)

Optional:
  DB_PATH           where to store the SQLite file (default: portal.db next to app.py)
  FFGLORY_SHARED_KEY  the x-api-key header value (defaults to the value used by the old dashboard)
  PORT              port for local runs (default 5000)

Notes:
- Admin passwords are hashed in the database the first time each admin is created.
  After that, change passwords from the panel. Changing ADMIN*_PASS later does not update an existing admin.
- The new database (portal.db) is separate from the old dashboard.db. Old reseller accounts are not
  migrated automatically. Recreate them in the Resellers tab or restore a backup from this app.
- Backups include password hashes. Keep the backup file private.
- Local run:  pip install -r requirements.txt  then  python app.py

Account rules:
- Every user can change their own password (Change password tab).
- Only admins can change another account's password or username (Accounts tab).
- Resellers cannot see or change admin accounts.
- To force the ADMIN1/ADMIN2 env passwords back, set ADMIN_RESET=1 once, restart, then remove it.
- If you rename an admin, the env username is recreated on restart only if that name is missing and its env password is still set.
