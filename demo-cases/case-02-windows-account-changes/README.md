# Case 02: Windows account changes

Two real Windows Security event logs (public test samples from the python-evtx/omerbenamram
`evtx` projects).

* `new_user_security.evtx` (host `IE8Win7`, 23 Oct 2013): the account `IEUser` is created and
  added to *Users*, *None* and **Administrators**.
* `security_short_selected.evtx` (host `temporal`, 29 Jun 2016): RDP (3389) connections from
  `23.94.153.202` blocked by the firewall, a failed RDP logon (type 10) and a failed credential
  check for `Administrator`.

| File | Kind | Parser | Events |
|---|---|---|---|
| `new_user_security.evtx` | `evtx` | evtx | 4 (4720, 4728, 4732 x2) |
| `security_short_selected.evtx` | `evtx` | evtx | 7 (5152, 5157, 4625, 4776, 4611, 4673) |

**Expected alerts**: User account created (medium), Account added to a privileged group (high).

**What to show**
* Timeline: `event_code:4732`, then click a row to open the event drawer with the raw XML fields.
* Alerts -> ATT&CK: the techniques for account creation and group membership.
* Entities: hosts `IE8Win7` and `temporal`, the external IP `23.94.153.202`.
* AI analyst: "Which accounts were given administrator rights, and by whom?"
* Response: *credential compromise* playbook.
