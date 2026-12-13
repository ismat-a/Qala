# Example: personal notes

A single HTML file; sign-up / sign-in and personal notes under RLS. No build step or packages.

```powershell
qala migrate
qala project create notes-demo            # "project 1 ready"
qala db push 1 examples/notes/schema.sql
qala keys create 1                        # put the output into KEY in index.html
qala serve
```

Open `index.html` in a browser (`python -m http.server` or the file directly). Sign up with two different
emails: each one sees, adds, edits and deletes only their own notes.
The access token expires after 15 minutes; the page refreshes it silently with the refresh token. "Sign out" deletes the refresh tokens.

Note: `schema.sql` also contains the UPDATE and DELETE policies; if you loaded an earlier version, recreate
the table or run these policies separately.
