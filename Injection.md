# Injection

**Definition:** Injection happens when untrusted input is folded into a database query, a shell command, or a rendered template, so the interpreter treats the attacker's data as code.

The root cause is always the same: **code and data share one channel** (a string), and the application fails to keep them separate.

---

## 1. Common weaknesses and misconfigurations

| Type | What goes wrong |
|---|---|
| SQL injection | Queries built with string concatenation or f-strings, e.g. `"SELECT * FROM users WHERE name='" + name + "'"` |
| Command injection | User input passed into `system()`, `os.popen()`, `exec()`, or `subprocess(..., shell=True)` (ping/traceroute/convert/"lookup" features are typical) |
| Server-side template injection (SSTI) | User input concatenated into the template *source* instead of passed as a template *variable* |
| Verbose errors | Raw database or stack-trace errors shown to the user, which helps the attacker map the query |
| Over-privileged DB account | App connects as `root`/`sa`/DBA, so one injection means full database compromise |
| Input checked only on the client | JavaScript validation can be bypassed with a proxy or `curl` |
| Blocklist filtering | Stripping words like `DROP` or `;` is easy to bypass (encoding, case changes, alternate syntax) |

---

## 2. How these are exploited

### 2.1 SQL injection
**Detection:** submit a single quote `'` or `"` and look for an error, a changed response, or a delay.

**Common techniques:**
- **Authentication bypass:** input such as `' OR '1'='1' -- ` turns the login query into one that is always true.
- **UNION-based extraction:** `' UNION SELECT username, password FROM users -- ` appends attacker-chosen data to the results. The attacker first finds the column count with `ORDER BY n`.
- **Boolean-based blind:** the page shows no data, but the true/false behaviour (`AND 1=1` vs `AND 1=2`) leaks data one bit at a time.
- **Time-based blind:** `AND SLEEP(5)` (or the DB equivalent) confirms injection through response delay.
- **Error-based:** forcing the DB to put data into an error message.

**Impact:** read or modify any data the DB account can reach, bypass login, and sometimes read files or reach the OS (depending on DB privileges).

### 2.2 Command injection
**Detection:** append shell metacharacters to an input that feeds a command (for example a hostname field) and see whether extra output or a delay appears.

| Metacharacter | Effect |
|---|---|
| `;` | Run a second command |
| `&&` / `\|\|` | Run a second command on success/failure |
| `\|` | Pipe output into another command |
| `` `cmd` `` / `$(cmd)` | Command substitution |
| newline (`%0a`) | Separate commands |

Example: a "ping" feature running `ping -c 1 <input>` given `127.0.0.1; id` also runs `id`. If no output is returned (blind), use a time delay (`; sleep 5`) or an out-of-band callback to confirm.

**Impact:** remote code execution as the web application's user, which is the foothold for privilege escalation (see the Host Hardening page).

### 2.3 Server-side template injection (SSTI)
**Detection:** submit a template expression and see if it is evaluated, e.g. `{{7*7}}` returning `49` (Jinja2/Twig style), `${7*7}` or `<%= 7*7 %>` for other engines. Different results help fingerprint the engine.

**Impact:** once the expression is evaluated, many engines allow access to internal objects, which escalates to reading files, leaking config/secret keys, or full remote code execution.

### 2.4 Tools (lab use only)
`sqlmap` (SQLi automation), `commix` (command injection), `tplmap` (SSTI), and Burp Suite Repeater for manual testing.

---

## 3. How to defend

### Primary defences
- **SQL: parameterized queries / prepared statements.** The query structure is sent separately from the data, so input can never become SQL.
- **Commands: avoid the shell.** Use library functions instead of shelling out, or pass an argument list with `shell=False` so no shell parses metacharacters.
- **Templates: never build template source from user input.** Pass user data in as variables and keep auto-escaping on. Use a sandboxed environment if users must author templates.

### Defence in depth
- **Allowlist validation:** accept only what you expect (e.g. hostname must match a strict pattern or IP format), rather than trying to block bad characters.
- **Least privilege:** DB account with only the permissions the app needs; run the app as an unprivileged user, ideally in a container with restricted capabilities.
- **Generic error messages** to users; log details server-side.
- **ORMs** help, but raw-query escape hatches can still be injectable.
- **WAF / monitoring** as an extra layer, never as the only fix.

### Vulnerable vs fixed (Python)

```python
# VULNERABLE: SQL
query = f"SELECT * FROM users WHERE name = '{name}'"
cursor.execute(query)

# FIXED: parameterized
cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
```

```python
# VULNERABLE: command
os.system("ping -c 1 " + host)

# FIXED: no shell, argument list, validated input
import ipaddress
ipaddress.ip_address(host)  # raises ValueError if not an IP
subprocess.run(["ping", "-c", "1", host], shell=False, check=True)
```

```python
# VULNERABLE: SSTI (user input becomes template source)
return render_template_string("Hello " + name)

# FIXED: user input is data, not template code
return render_template_string("Hello {{ name }}", name=name)
```

---

## 4. Quick summary

| | Weakness | Exploit | Fix |
|---|---|---|---|
| SQLi | String-built queries | `' OR 1=1 --`, UNION, blind | Parameterized queries |
| Command injection | Shell with user input | `; id`, `$(id)` | No shell, allowlist input |
| SSTI | Input in template source | `{{7*7}}` | Pass input as variables, sandbox |

## References
- OWASP Top 10: Injection
- OWASP Cheat Sheets: SQL Injection Prevention, OS Command Injection Defense
- PortSwigger Web Security Academy: SQLi, OS command injection, SSTI labs
