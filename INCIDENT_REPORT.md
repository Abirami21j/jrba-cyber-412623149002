# Cybersecurity Incident Report

## Summary

The log analysis identified suspicious SSH login activity and possible web application attacks against the pharmacy web server. The most serious finding was a successful login from `203.0.113.45` after 41 failed password attempts. The attacker subsequently used the `backup` account to create a new user named `support` and change its password.

## Timeline

| Date and time (2026) | Activity |
|---|---|
| Nov 17, 22:14 | Web requests attempted to access `/.env`, directory traversal paths and suspicious SQL/XSS inputs. |
| Nov 18, 02:10–02:17 | 41 failed SSH login attempts from `203.0.113.45`. |
| Nov 18, 02:19 | Successful SSH login as `backup` from the same IP. |
| Nov 18, 02:21 | A new account named `support` was created. |
| Nov 18, 02:22–02:24 | Password change and archive creation commands were executed. |
| Nov 18, 02:47 | Successful SSH login as `support` from the same IP. |

## Impact

The successful logins and account creation indicate possible unauthorized access. Sensitive configuration files and website directories may have been targeted. The logs alone cannot confirm whether data was stolen or modified.

## Containment

- Block suspicious external IP addresses after validating them.
- Disable the suspicious `backup` and `support` accounts until investigated.
- Restrict SSH access and require strong authentication.
- Preserve the original logs for further investigation.

## Eradication and recovery

- Review and remove unauthorized accounts, SSH keys and scheduled tasks.
- Check website files and configurations for unauthorized changes.
- Reset potentially compromised passwords.
- Restore affected files from trusted backups.
- Monitor authentication and web access logs.

## Lessons learned

Enable multi-factor authentication, implement login rate limiting, restrict administrative access and regularly review server logs. Web application security testing and secure configuration management should be performed regularly.

## IP Address Triage

| IP address | Type | Observation | Recommended action |
|---|---|---|---|
| `203.0.113.45` | External | 41 failed logins followed by successful logins. | Block and investigate immediately. |
| `198.51.100.23` | External | 24 failures distributed across multiple usernames. | Investigate possible password spraying. |
| `198.51.100.9` | External | 14 failed login attempts. | Monitor and investigate. |
| `10.20.0.31` | Internal | 8 failed attempts from an office PC. | Verify with the device owner. |
| `198.51.100.110` | External | 4 failed login attempts. | Continue monitoring. |

"A successful login after numerous failed attempts is more serious than failed attempts alone because it may indicate that an attacker has gained unauthorized access to the system. Further investigation is required to confirm the extent of the compromise."