# gateway-runner

Class B support for agent-gateway: encrypted custody of vendor OAuth logins, leases, a runner for the
official CLIs, route classes, and an allowlisted `CONNECT` proxy. The crate documentation has an
example that wires all parts together.

## Security boundary

A CLI runs as the user of the gateway. The runner gives it no tools, no inherited variable and a
private home. It is no sandbox.

| Asset | Protected from a CLI by | Not protected from hostile code in a CLI |
| --- | --- | --- |
| Memory and environment of the gateway | `harden_process` (`PR_SET_DUMPABLE = 0`, Linux only) | A process with `CAP_SYS_PTRACE` can still read them |
| Master key file | Nothing in this crate | Each process of the same user can read the file |
| Login files of other turns | Tools that are off, and random home names | Each process of the same user can read the files |

If you must also protect the last two, use the operating system:

- Run one gateway for each trust domain, in its own container or as its own user. Give it its own
  scratch directory and only the accounts of that domain.
- Make the key file readable only at the start, or take the keys from a KMS with
  `MasterKey::from_bytes`.
- Do not give the container `CAP_SYS_PTRACE`.

## Master keys

Set one of these variables. If you set both, the gateway does not start.

| Variable | Value |
| --- | --- |
| `GATEWAY_CLASS_B_MASTER_KEYS_FILE` | Path of a file with the keys (preferred) |
| `GATEWAY_CLASS_B_MASTER_KEYS` | The keys themselves |

The form is `id:base64[,id:base64...]`. In a file, a line break can stand for the comma. The first key is
active, and the others only open older logins. `MasterKeyring::from_env` removes the second variable
from the environment, so no child process inherits it. The kernel keeps a copy in
`/proc/<pid>/environ`, so call `harden_process` first in `main`.

## Who can change a stored login

Only the operator, with an enrolment, and the internal runner, after a CLI refreshed its login. The
runner's login must also name the same vendor account as the stored one.

An app that leases a login cannot return a changed one. The API answers `403 login_not_accepted`, and the
lease does not change. No login format proves which account its refresh token belongs to, so an app
could otherwise put the login of another account into the pool. If the CLI of an app refreshes the
login, the vendor can end the stored refresh token. The operator must then enrol the new login.

## Limits that the operator sets

These limits have no default value. Without a value, there is no limit.

| Setting | Effect |
| --- | --- |
| `CustodyConfig::max_lease_lifetime` | No renewal keeps a lease alive for longer |
| `connect_proxy.max_tunnels` | Most open tunnels of all apps |
| `connect_proxy.max_tunnels_per_app` | Most open tunnels of one app |
| `connect_proxy.max_tunnel_age_secs` | A tunnel closes at this age |

An enabled proxy also needs `connect_proxy.token_recheck_secs`. An open tunnel checks its app token at
this interval, and closes when the token or its scope is gone.
