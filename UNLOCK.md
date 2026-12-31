# Unlocking an account locked by automatic response

A user says they cannot log in and the shell prints a notice about suspicious
behaviour. This is the procedure.

**What the lock does not do.** It only appends `exit 1` to `~/.bashrc` and `~/.bash_profile`, so it stops an
interactive bash login. A command over ssh (where `.bashrc` returns early for non-interactive shells), `bash --norc`,
another shell and SFTP still work, and keys, password and crontab stay as they are. To shut an account out, use
`usermod --expiredate 1 <account>` (undo: `usermod --expiredate "" <account>`).

**Read this first: unlocking does not fix anything.** The lock was triggered by
one of the playbook's triggers (a changed SSH key, or an `escalation:*` offence such as refused `sudo` attempts or a
reverse shell; the record below names it). If the account really was compromised and
you only unlock it, the attacker keeps their access. Verify before unlocking.

---

## 1. Find out what happened

Every executed intervention is recorded in the server's permanent security
history, which survives the issue being closed or deleted:

```bash
grep auto_response /var/log/sentinel-commander/security.log | tail
```

One record looks roughly like this:

```json
{"ts": "...", "event": "auto_response", "key": "AGENT|<host>|<check>",
 "host": "<host>", "playbook": "compromised_account",
 "trigger": "persistence:authorized_keys", "user": "<account>",
 "steps": ["ban_source_ips", "lock_shell", "kill_user_processes"],
 "undo": "/var/lib/sentinel-agent-root/unlock-<account>-<time>.sh"}
```

That tells you the account, the host, what triggered it, which steps ran and
where the unlock script is.

In the Sentinel UI the same finding is in the **security** channel. It does not
close on its own, so it is still there — with the collected evidence attached:
the changed file, the process list, connections and recent logins at the moment
of detection.

## 2. Decide whether the change was legitimate

From the evidence in the finding:

- **The changed file.** `authorized_keys` carries *public* keys, so you can see
  exactly which key was added. Does the user recognise it? Is the comment at
  the end of the key theirs?
- **Recent logins.** Where was the account connecting from when the key
  appeared? Does that match where the user says they work?
- **Processes and connections** at the time of detection.

A legitimate case usually looks like: the user added their own new key, from
their usual address, and knows about it. Anything else deserves a closer look
before you unlock.

## 3. Unlock

On the host where the lock happened:

```bash
/var/lib/sentinel-agent-root/unlock-<account>-<time>.sh
```

The script restores the original shell startup files from the backups taken
before the lock and prints what it restored. It is deliberately conservative:
if a backup is missing it says so and does not touch that file.

### Banned IPs are separate

The script does **not** unban addresses — that is intentional, so unlocking the
shell does not silently reopen network access. Unban explicitly:

```bash
fail2ban-client unban <IP>
```

The addresses that were banned are in the `steps` detail of the record and in
the finding in the UI.

### Killed processes do not come back

`kill_user_processes` terminated everything the account was running, batch jobs
included. Those are gone; the user has to start them again. Say so when you call
them back — it is better than them discovering it later.

## 4. Close the finding

The finding stays open until a person acknowledges it. Acknowledge it only once
you know whether the change was legitimate — that is the whole reason the
security channel does not close itself.

---

## If the lock was wrong

Two things are worth doing, in this order:

1. **Unlock the user**, so they are not blocked while you investigate.
2. **Add the account to `never_lock.users`** if it is a service or shared
   account that should never be locked, and reload the agent configuration
   (`kill -HUP <agent PID>`; the agent reads its config on SIGHUP, not on its
   own).

If false positives repeat, switch `mode` back to `dry_run` on that host. The
findings keep being reported and the evidence keeps being collected — only the
intervention stops.

## If you are not sure the lock was enough

The playbook is narrow by design: it bans the addresses of active sessions,
blocks shell logins and kills processes **on that one host**. It does not touch
other hosts, and a key planted in a shared home directory is reachable from
every node that mounts it. Check the other nodes.
