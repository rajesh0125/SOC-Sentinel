# Normalized event schema

Every parser outputs this shape, so the rules never care where a log line came from.

| Field | Type | Example | Notes |
|---|---|---|---|
| timestamp | ISO 8601 string | 2026-11-27T01:30:00 | naive UTC |
| host | string | server01 | machine that produced the log |
| source | string | linux_auth, windows_security, web_access, firewall | |
| event_type | string | login_failed | login_failed, login_success, privilege_assigned, user_created, log_cleared, connection_attempt, http_request |
| username | string or null | admin | for user_created: the NEW account |
| source_ip | string or null | 203.0.113.200 | |
| dest_port | int or null | 22 | network events |
| status | string | failure | success, failure, info |
| url | string or null | /.env | web events |
| raw | string | original log line | kept as evidence |

## Windows Event IDs handled

| ID | Meaning | Mapped to |
|---|---|---|
| 4624 | Successful login (types 2, 3, 7, 10, 11) | login_success |
| 4625 | Failed login | login_failed |
| 4672 | Special privileges assigned | privilege_assigned |
| 4720 | User account created | user_created |
| 1102 | Audit log cleared | log_cleared |

Service logins (type 5), machine accounts (ending in `$`) and system accounts are skipped, and counted as `skipped`.
