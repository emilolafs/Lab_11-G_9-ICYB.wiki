# Broken Access Control

**Definition:** Broken access control happens when the application fails to enforce *who is allowed to do what*. Authentication answers "who are you?"; access control answers "are you allowed to do this?". The server must check on **every request**, because anything the client sends can be changed.

---

## 1. Common weaknesses and misconfigurations

| Type | What goes wrong |
|---|---|
| IDOR (insecure direct object reference) | Records or files are fetched by an ID in the URL/body (`/invoice?id=1042`) and the server never checks that the logged-in user owns that object |
| Missing authentication | Endpoints, admin panels, APIs or file downloads reachable with no login at all, often because they were "hidden" rather than protected |
| Path traversal | A file-serving feature takes a filename and does not stop `../` sequences, so the user escapes the permitted directory |
| Client-controlled privilege fields | The server trusts a role/admin value sent by the client (hidden form field, cookie, JSON property such as `"role":"admin"`); this is called mass assignment when the framework binds all submitted fields to the model |
| Trusting headers | App treats headers like `X-Forwarded-For`, `X-Forwarded-Host` or a custom `X-Staff: true` as proof of identity or origin, but the client can set them |
| Predictable identifiers | Sequential IDs (1, 2, 3...) make enumeration trivial |
| Checks only in the UI | Buttons hidden for normal users, but the underlying endpoint is not protected |
| Forced browsing | Unlinked pages (`/admin`, `/backup`, `/old`) with no access check |
| HTTP method gaps | `GET` is protected but `POST`/`PUT`/`DELETE` on the same URL is not |

---

## 2. How these are exploited

### 2.1 IDOR
1. Log in as a normal user and note an ID in a request (`/api/orders/1042`).
2. Change it to another value (`1041`, `1043`) in the browser or in Burp Repeater.
3. If the server returns someone else's data, the check is missing.
4. Automate with Burp Intruder or a short script looping over a range of IDs.

The same idea applies to file downloads (`/download?file=report_17.pdf`) and to write actions (changing another user's email or password by editing the user ID in the request).

### 2.2 Unauthenticated endpoints
- Request protected URLs without a session cookie and compare responses.
- Guess or enumerate paths (`/admin`, `/api/users`, `/backup`, `/uploads`) with a wordlist tool such as `gobuster` or `ffuf`.
- Read JavaScript files and API docs for endpoints the UI never shows.

### 2.3 Path traversal
- Take a parameter like `?file=notes.txt` and try `?file=../../../../etc/passwd`.
- Bypass naive filters with URL encoding (`..%2f`), double encoding (`%252e%252e%252f`), nested sequences (`....//`), or absolute paths (`/etc/passwd`).
- Targets: configuration files, source code, credentials, SSH keys, application secrets.

### 2.4 Setting fields or headers the client should not control
- **Role field:** intercept a registration or profile-update request and add or change `role=admin`, `isAdmin=true`, or `"role":"admin"`. If the server binds it, you are now an admin.
- **Trusted header:** add `X-Forwarded-For: 127.0.0.1` to look like a local/internal request, or a header such as `X-Staff: 1` / `X-Admin: true` if the app uses it to grant access.

### 2.5 Tools (lab use only)
Burp Suite (Proxy, Repeater, Intruder), `ffuf`/`gobuster`, browser dev tools, `curl`.

**Impact:** reading or modifying other users' data, full account takeover, access to admin functionality, and disclosure of server files and secrets.

---

## 3. How to defend

### Primary defences
- **Deny by default.** Every endpoint requires authentication and an explicit permission check unless it is deliberately public.
- **Enforce authorization on the server, on every request,** and check *ownership*: "does this object belong to the current user?" (query with `WHERE id = ? AND owner_id = current_user`).
- **Take identity from the session, not the request.** Never accept a user ID, role or privilege flag from the client.
- **Path traversal:** map IDs to files on the server, or resolve the full path and verify it stays inside the allowed base directory.
- **Mass assignment:** bind only an explicit allowlist of fields; never bind `role`/`isAdmin`.
- **Do not trust headers** for security decisions. Only trust forwarding headers set by your own reverse proxy, and strip them from incoming client traffic.

### Defence in depth
- Use random, unguessable identifiers (UUIDs); useful, but never a substitute for an ownership check.
- Centralize access control in one tested middleware/policy layer rather than scattering checks.
- Apply least privilege to the app's own OS account so a traversal bug reads as little as possible.
- Log access-control failures and alert on repeated ones (enumeration shows up as many 403/404s).
- Write tests that try accessing another user's data and admin routes as a normal user.

### Vulnerable vs fixed (Python/Flask)

```python
# VULNERABLE: IDOR (no ownership check)
@app.route("/invoice/<int:invoice_id>")
def invoice(invoice_id):
    return db.get_invoice(invoice_id)

# FIXED: ownership enforced from the session
@app.route("/invoice/<int:invoice_id>")
@login_required
def invoice(invoice_id):
    inv = db.get_invoice(invoice_id)
    if inv is None or inv.owner_id != current_user.id:
        abort(404)
    return inv
```

```python
# VULNERABLE: path traversal
return send_file("/var/app/files/" + request.args["file"])

# FIXED: resolve and confirm it stays in the base directory
base = Path("/var/app/files").resolve()
target = (base / request.args["file"]).resolve()
if not target.is_relative_to(base):
    abort(403)
return send_file(target)
```

```python
# VULNERABLE: client sets its own role
user = User(**request.json)

# FIXED: allowlist fields, set role on the server
data = {k: request.json[k] for k in ("name", "email") if k in request.json}
user = User(**data, role="user")
```

```python
# VULNERABLE: trusts a client-supplied header
if request.headers.get("X-Staff") == "true":
    allow_admin()

# FIXED: decide from the authenticated session
if current_user.is_authenticated and current_user.role == "staff":
    allow_admin()
```

---

## 4. Quick summary

| | Weakness | Exploit | Fix |
|---|---|---|---|
| IDOR | No ownership check | Change the ID in the request | Check ownership server-side |
| No authentication | Unprotected endpoint/download | Forced browsing, enumeration | Deny by default, require login |
| Path traversal | Unvalidated filename | `../../etc/passwd` | Resolve path, enforce base directory |
| Client-set fields/headers | Trusts role field or header | Add `role=admin`, spoof header | Allowlist fields, use session identity |

## References
- OWASP Top 10: Broken Access Control
- OWASP Cheat Sheets: Authorization, IDOR Prevention, Mass Assignment
- PortSwigger Web Security Academy: Access control, Path traversal labs