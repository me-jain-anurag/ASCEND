# `demo.md` — running and demonstrating ASCEND

The runbook for the review. Doc 05 §2 asks for this file; this is it, plus the
testing pass you should do **before** standing in front of anyone.

No prior knowledge of the codebase is assumed. If you can open a terminal, you
can run this.

---

## TL;DR

```bash
PYTHONPATH=. .venv/bin/pytest             # 1. prove the logic  -> 97 passed
bash lab/down.sh && bash lab/up.sh        # 2. rebuild the lab  -> 4 hosts (~2s cached)
.venv/bin/python collectors/collect.py    # 3. go look at it    -> 4 vectors, 5 declined
python3 enumerator/pathfinder.py          # 4. find the routes  -> 2 minimal paths
.venv/bin/python -m verifier check        # 5. lab healthy?     -> canary on lab hosts
.venv/bin/python service/main.py          # 6. API   :8000  (own terminal)
cd dashboard && npm run dev               # 7. UI    :5173  (own terminal)
```

---

## 1. What you are actually saying

Four sentences. Everything else is support for the third one.

1. **"Here's a small network."** A web server, an app server, a database. The
   database holds the valuable data.
2. **"An attacker landing on the web server can reach the database as root"** —
   and we found the routes *automatically*, by reading the machines' own
   configuration.
3. **"Here's the one cheapest fix that kills every route."** Not "patch
   everything" — "fix this one thing first."
4. **"Watch — we apply it and the routes disappear."** Demonstrated, not claimed.

## 2. How the pieces fit

```text
lab/          4 Docker containers on 2 internal bridges (DMZ + Core)
   |          "go look at those machines and write down what you see"
   v
collectors/   -> environment_graph/facts.json
   |          "given what's there, what could an attacker do?"
   v
enumerator/   -> the attack paths
   |          "which single fix kills the most paths?"
   v
chokepoint/   -> the ranked fixes (what-if & live_lab)
   |
   v
scorer/       -> calibrated ML exploitability probabilities (Lab + 9,887-CVE)
service/      serves all of it as JSON & SSE on :8000
dashboard/    draws it on :5173

verifier/     goes back into the lab and RUNS each step, to prove the
              paths are real rather than merely reasoned
```

Each arrow is a separate program, and that is the point. The collector does not
know what an "attack path" is; the enumerator does not know Docker exists. So
when the enumerator finds a path, it found it from **evidence**, not from a hint
someone planted for it.

---

## 3. Setup (once per machine)

**Ubuntu / Debian**

```bash
curl -fsSL https://get.docker.com | sh
sudo apt-get install -y python3-venv nodejs npm
sudo usermod -aG docker "$USER"
```

**Arch** — `get.docker.com` has no Arch support, so install from the repos:

```bash
sudo pacman -Syu --needed docker docker-compose python nodejs npm
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

> **Keep the `-yu`.** Installing `python nodejs npm` with plain `-S` on a system
> that has not been fully upgraded is a *partial upgrade*: the new Python and
> Node are built against a newer glibc than the one installed, and fail with
> `version 'GLIBC_2.44' not found` (Python) or `libada.so.N: cannot open shared
> object file` (Node). If you already hit that, see §7.

> **Now log out of your desktop and log back in.** Linux fixes your groups at
> login, so until you do, `docker` fails with *permission denied* — and it fails
> per-terminal, which is maddening to debug. Confirm with `docker ps` (no
> `sudo`), or `id -nG | grep -w docker` — that checks the shell itself, which is
> what any server you start from it inherits. A new terminal is **not** enough;
> it must be a full logout.

Then the project dependencies, from the repo root:

```bash
python3 -m venv .venv
.venv/bin/pip install -r service/requirements.txt -r verifier/requirements.txt
cd dashboard && npm install && cd ..
```

Check it once, well before demo day:

```bash
PYTHONPATH=. .venv/bin/pytest              # 97 passed
cd dashboard && npm run build && cd ..     # ✓ built
```

`.venv/bin/python` is the Python that has our packages. Plain `python3` will
fail for anything except the path-finder, which deliberately needs nothing —
including the collector, which needs PyYAML to read `scope.yaml`. Don't
`pip install` into the system Python to get around it: Arch and current Ubuntu
refuse (`externally-managed-environment`), and the venv is the fix anyway.

---

## 4. Running it

Three terminals. Two of them stay open.

```bash
# Terminal 1 — build the lab, then analyse it
bash lab/down.sh && bash lab/up.sh     # 3 containers, ~2s once cached
.venv/bin/python collectors/collect.py # look at them -> facts.json
python3 enumerator/pathfinder.py       # find the routes -> 2 paths
.venv/bin/python -m verifier check     # canary reachable on all 3?

# Terminal 2 — the API (leave running)
.venv/bin/python service/main.py       # port 8000

# Terminal 3 — the dashboard (leave running)
cd dashboard && npm run dev            # port 5173
```

Open <http://localhost:5173>. The header should read **Backend Online**.

**Pre-flight:** `97 passed` · `verifier check` OK · collector shows
`4 vectors` and `5` declined · `2 attack paths` · dashboard loads · you clicked
**Reset** so no fix is left applied from a rehearsal.

---

## 4b. What each module is for

| Module | What it is for |
|---|---|
| `scope.yaml` | Single source of truth: techniques in scope, evidence each needs, cost of each fix. Written by humans, read by the code. |
| `lab/` | The three fake machines, with weaknesses deliberately planted. |
| `collectors/` | Goes and looks at them; writes `facts.json`. |
| `knowledge_graph/` | Public reference data (ATT&CK, CVE, CWE) so findings are named properly. |
| `enumerator/` | Works out every route from foothold to crown jewel. |
| `chokepoint/` | Works out which fixes kill the most routes for the least effort. |
| `verifier/` | Goes back and **actually runs** each step, to prove the routes are real. |
| `service/` | Ties it together, serves JSON on port 8000. |
| `dashboard/` | Draws it. |
| `tests/` | Checks all of the above, including that nothing claims an execution that never happened. |

**Everything up to `enumerator/` is reasoning. `verifier/` is what checks that
reasoning against reality.** That split is the argument of the project.

---

## 5. The demo — about 5 minutes

Each beat below gives you three things: **what to do**, what is *actually*
happening underneath (for the technical question that follows), and the plain
sentence to say out loud.

---

### Beat 1 — "This is the lab" · 0:00, 30s

**Do:**

```bash
docker compose -f lab/docker-compose.yml ps
```

**Technically.** Three `debian:bookworm-slim` containers on *two* Docker bridge
networks, both marked `internal: true` — no route to the internet or your
campus network, and no ports published to the host. `app01` is deliberately
dual-homed: it sits on `ascend_dmz` with `web01` **and** on `ascend_core` with
`db01`. `web01` and `db01` share no network at all, so they cannot route to each
other. That segmentation is the thing the collector later has to *discover*
rather than be told.

**Say:** "Three Linux machines on two isolated networks — no internet, nothing
exposed to my laptop. `web01` is where an attacker gets in. `db01` holds the
data we care about."

---

### Beat 2 — "The weaknesses are real, not JSON we wrote" · 0:30, 45s

**Do:**

```bash
docker exec ascend-web01 ls -l /var/www/.ssh/id_rsa
docker exec ascend-app01 sudo -l -U appuser
```

**Technically.** The first prints `-rw-r--r--`, mode 0644 — an SSH *private* key
readable by every account on the box. The second asks `sudo` itself (not a
config file) what `appuser` may do, and it answers `(root) NOPASSWD: /bin/tar`.
`tar --checkpoint-action=exec=` runs an arbitrary command, so that rule is
equivalent to handing out a root shell. Both are genuine OS state, planted by
`lab/seed/*.sh` at image build.

**Say:** "A private SSH key readable by everyone on the box. And `appuser` can
run `tar` as root with no password — `tar` can spawn a shell, so that rule *is*
a root shell. We didn't write these into a config file. They're really on these
machines."

---

### Beat 3 — "The collector goes and looks" · 1:15, 60s

**The strongest beat. Don't rush it.**

**Do:**

```bash
.venv/bin/python collectors/collect.py
```

**Technically.** Nine probes run over `docker exec`, reading `/etc/passwd`,
`sudo -ln -U`, setuid binaries, listening sockets and candidate credential
files. Every private key found is parsed as `openssh-key-v1` in pure Python and
reduced to a `SHA256:` fingerprint — byte-identical to `ssh-keygen -lf` — then
compared against every `authorized_keys` entry on every host. Reachability is
measured by opening **real TCP connections** from inside each source container,
to the target's DNS name *and* each of its addresses. `derive.py` then applies
the rules in `scope.yaml` to decide which raw observations amount to a weakness.

Point at three things:

**(a) The credential-reuse line.**
> "It found the private key on web01, fingerprinted it, and matched that
> fingerprint against every `authorized_keys` on every machine. The same key
> opens app01 *and* db01. Nobody told it that — it's a cryptographic match."

**(b) 10 reachability edges, and no `web01 → db01`.**
> "It opened real TCP connections from inside each container (`4` containers across `ascend_dmz` and `ascend_core`). `app01` and `ci01` are dual-homed, while `web01` simply cannot reach the database directly. That's how it discovers the network segmentation—we didn't declare it."

**(c) The 5 declined controls.** Read them aloud.
> "This is the part I'd want to see if I were you. It found a NOPASSWD sudo rule
> for `/bin/ls` and said no — `ls` can't give you a shell. It found the *same*
> private key on `app01` and said no — that copy is mode `0600`, only its owner
> can read it. It checked kernels across `app01` (`5.10.150`), `ci01` (`6.1.76`),
> and `web01` (`5.4.0`) and declined all three via branch-aware rules. A scanner
> that flags everything proves nothing. Ours examines negative controls and
> records why each was cleared."

---

### Beat 4 — "Here are the routes" · 2:15, 30s

**Do:** the Attack Paths tab (easier to read on a projector than the terminal).

**Technically.** A depth-first search over the attacker's *state*: the set of
`(host, privilege)` pairs held, plus the set of credentials held. Three move
types grow that set — harvest a credential from a readable file (T1552.001),
log in elsewhere with a held credential (T1021.004 + T1550), or escalate locally
(T1548.003, T1068). Every sequence ending at `db01:root` is recorded. Visited
states are pruned, so it terminates.

**Say:** "Six routes from a foothold on web01 to root on the database. Each step
is a named MITRE ATT&CK technique — a harvested key, a sudo misconfiguration, a
setuid binary, a kernel exploit. They differ in how they travel, but they all
start from that one exposed key."

---

### Beat 5 — "And we don't just claim it — we run it" · 2:45, 75s

**This is the beat the whole project exists for.**

**Do:** click **Verify** (or `curl -X POST localhost:8000/api/verify`). Takes
about 10 seconds, because it is doing real work.

**Technically.** Each lab host carries a **canary**: `/root/.ascend_canary`,
mode 0400, containing a random secret regenerated at every build. Every
escalation technique ends by trying to read it. If the secret appears in stdout,
privilege genuinely escalated — that is the only criterion, identical across
techniques, so results are comparable. An adapter never decides its own result
from an exit code.

Lateral movement is checked differently but just as concretely: the adapter
copies the 0644 key to a private path, `chmod 600`, and SSHes — because OpenSSH
*refuses* a world-readable key, which is exactly the property that makes it a
finding. Success means a session actually opened as the expected user.

What comes back:

```
1 verified · 1 partial · 0 failed      precision 0.5
```

One route proven end to end. The other stops at the kernel step.

**Say (the part that passed):** "Everything so far was reasoning. Now we go and
do it. One of these two routes is proven end to end — we read the exposed key
as www-data, SSH'd to app01 and landed as appuser, SSH'd on to db01 as dbuser,
and became uid 0 through a setuid binary. Five of the six individual steps
executed and succeeded. Not asserted — executed."

**Say (the part that didn't) — do not skip this:** "The other route ends on
the DirtyPipe kernel exploit, and that reports *not executable*, with the reason.
Containers share the host machine's kernel, so db01 doesn't really run the
vulnerable 5.16.0 our graph says it does. We could have made those green very
easily. We didn't, because a verifier that reports a success it didn't achieve
makes every other number we show you worthless. So that route is *partial*:
not proven, and not disproven either."

**Why this pairing is the point.** The same run produced both a route proven by
execution and a route we refused to claim. That is the difference between a tool
that reports what it found and one that reports what you want to hear.

**If asked how you'd finish it:** a genuinely vulnerable kernel, which means the
three-VM fallback in docs/02 §6 rather than containers.

---

### Beat 6 — "Here's the cheapest fix" · 4:00, 30s

**Do:** the Remediation tab.

**Technically.** Greedy weighted set-cover over the enumerated paths. Each
candidate fix's effect is not inferred from the graph — it is **measured**: the
engine removes that fix from a copy of the facts, re-runs the real path-finder,
and diffs the surviving paths against the baseline. Candidates come in two
kinds, because they are genuinely different remediations: removing a vector, and
revoking a reused credential everywhere it is accepted.

**What's on screen.** Each fix shows `N / 2 paths eliminated` and, under it, how
many of *those* paths the verifier proved by execution (the dashboard runs
Verify on load, so this is populated). The panel shows no effort rating: the
per-fix cost in `scope.yaml` is a hand-written estimate, not a measurement, so
it is marked *Effort: not modelled (WIP)* rather than drawn as a star rating.
The ranking still uses that estimate internally.

```
fix-01  2 / 2   1 of 2 execution-verified   remove the exposed key on web01
fix-03  1 / 2   0 of 1 execution-verified   patch CVE-2022-0847 on db01
fix-04  1 / 2   1 of 1 execution-verified   strip setuid from find on db01
fix-05  0 / 2   0 of 0 execution-verified   remove the NOPASSWD sudo rule
```

**Say:** "Deleting one file kills both routes. Patching the kernel only kills
one, because db01 has a second way to root — so patching that CVE alone would
leave half the routes open. The sudo rule on app01 is a real misconfiguration,
but no route to the database needs it, so fixing it removes nothing. And look
at the verified counts: the route the kernel patch removes is exactly the one we
could *not* execute, while the setuid fix removes the route we proved.
Every one of these counts is computed: we remove the fix, re-run the whole
path-finder, and count what's left."

---

### Beat 7 — "Watch — What-If, Live Lab Hardening, Multi-Branch & Hot-Add" · 4:30, 60s

**Do:**
1. On **Remediation**, toggle **What-If (Read-Only)** and click **Apply** on **fix-03** (the SUID `find` fix — removes `path-01`, leaving `path-02` DirtyPipe). Click **Reset**.
2. Toggle **Live Lab Apply** and click **Apply** on **fix-01** (`chmod 0600 /var/www/.ssh/id_rsa`). Confirm `0` paths survive, and optionally check `docker exec ascend-web01 ls -l /var/www/.ssh/id_rsa` (`-rw-------`). Click **Reset** — the backend restores the container file permissions back to baseline (`0644`) automatically.
3. Switch scenario to **Multi-Branch** (`app01` + `ci01`, `8` routes + off-route CVSS `8.8` Docker socket) to show ASCEND solving all `8` routes at cost `2` while CVSS-first wastes its top patch on the off-route Docker socket.
4. Click **+ Add Host (db02)** in the Network tab and expand the **Live Activity Log** drawer (`/api/events`) to show real-time SSE re-enumeration when topology changes mid-demo.

---

## 9. Remaining boundaries — say this before you're asked

- **Syscall telemetry:** `verifier/telemetry.py` exposes the interface, with Falco/eBPF streaming left for future work rather than faked.
- **Live kernel CVE execution:** DirtyPipe (`CVE-2022-0847`, `T1068`) honestly reports `not_executable` because containers share the host Linux kernel; testing kernel CVEs live requires QEMU/KVM micro-VMs.
- **Ordinal effort weights:** Per-fix effort scores in `scope.yaml` are ordinal maintenance estimates (`1` for quick local hardening, `5` for kernel patching), shown explicitly alongside the computed route-elimination counts.

## 6. The questions you will get

**"Is that database kernel real?"**

No — and the tool says so itself, which is the answer.

> "Containers share the host's kernel, so three containers cannot genuinely run
> three different kernel versions. The lab *declares* db01's kernel, and every
> finding derived from it is tagged `provenance: declared` and printed with a
> `!`. Everything else — file permissions, sudo rules, key fingerprints, network
> reachability — is measured on the live machine. Switching to three VMs instead
> of containers makes the kernel measured too, with no code change."

**"Your precision is 0.5. What does that actually mean?"**

> "It means one of our two routes was proven end to end by running it, and one
> was not. The one that wasn't ends on the DirtyPipe kernel exploit,
> which cannot run in a container lab because containers share the host machine's
> kernel. We report it as *partial*, not failed — failing would claim the
> attack doesn't work, and we haven't shown that. Step by step, 5 of the 6
> individual steps executed and succeeded."

**"Why is db01 root reachable two ways?"**

> "Deliberately. It has a setuid binary and a vulnerable kernel. The setuid route
> a container can genuinely execute, so it gives us a fully verified path; the
> kernel route it cannot, so it shows you what we do when we can't verify
> something. Having both in one demo is the honest picture — and it also shows
> why patching that one CVE would not be enough."

**"Couldn't you just make that last step pass?"**

Yes, trivially — and we deliberately removed the code that did.

> "An earlier version of our lab shipped a 'DirtyPipe exploit' that was really a
> setuid-root program calling setuid(0), with no exploit logic in it. It returned
> root because of its file permissions, on any kernel, and our verifier recorded
> T1068 as verified. We found it by removing the setuid bit: it then failed on
> an unchanged kernel, which proves the 'verification' was measuring a file mode.
> We deleted it, and the verifier now checks the running kernel before it will
> run anything. There's a test that fails the build if exploit binaries come
> back."

**"Why does every fix say 'Effort: not modelled'?"**

> "Because we don't measure effort yet. Each fix has a cost in our scope file, but
> it's a number a person wrote down — one for 'minutes', five for 'needs change
> control'. It used to be drawn as a star rating, which made a guess look like a
> measurement, so we took it off the screen until there's a real model behind it.
> Everything else on that panel is computed."

**"Isn't this just BloodHound?"**

See doc 01 §6. Short version: BloodHound maps Active Directory relationships.
This reasons about Linux host configuration, and verifies by execution.

**"The network is tiny."**

> "It is. But the enumeration is a depth-first search over the attacker's
> (host, privilege) state space, and the remediation is greedy weighted
> set-cover — the same code runs unchanged on a larger fact set. Only the input
> grows."

**"Could you have planted the answer?"**

> "Run `python3 collectors/collect.py --from-raw collectors/fixtures/lab_capture.json`
> and change a rule in `scope.yaml`. The findings change accordingly. Nothing
> downstream of the collector knows what was planted."

---

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `permission denied ... docker.sock` | that terminal's session predates `usermod -aG docker` | log out of the desktop and back in; or `newgrp docker` in **each** terminal |
| lab starts, but `/api/verify` returns 503 | the API terminal lacks Docker access, the lab terminal has it | same fix, applied to the API terminal — then restart the API |
| still 503 after `newgrp docker` | the server you're talking to was started **before** `newgrp`, so it never got the group; a second start then failed with *Address already in use* and the old one kept serving | stop every API process (row below), then start it from the `newgrp` shell. Check a running server with `grep Groups /proc/<pid>/status` — the list must contain docker's GID (`getent group docker`) |
| `docker: command not found` on Arch | `get.docker.com` does not support Arch | `sudo pacman -S --needed docker docker-compose && sudo systemctl enable --now docker` |
| `docker compose` unknown, `docker-compose` works | Compose v1 only | install the v2 plugin (§3.2); this project needs `docker compose` |
| `Cannot connect to the Docker daemon` | the service is not started (common on Arch) | `sudo systemctl enable --now docker` |
| `no lab hosts found. Is the lab up?` | containers are not running | `bash lab/up.sh` |
| `ModuleNotFoundError: uvicorn` / `docker` / `yaml`, or `PyYAML is required to read scope.yaml` | used system `python3` instead of the venv | `.venv/bin/python ...` |
| `pip install` fails with `externally-managed-environment` | installing into the system Python, which Arch and current Ubuntu forbid | use the venv: `.venv/bin/pip install ...` |
| `python3` fails with `version 'GLIBC_2.44' not found`, or `node` with `libada.so.N: cannot open shared object file` | **Arch partial upgrade**: Python/Node were upgraded without the glibc/ada they were built against | `sudo pacman -Syu`. If you can't upgrade everything now, roll the two back from the cache: `sudo pacman -U /var/cache/pacman/pkg/{python,nodejs}-<previous-version>-*.pkg.tar.zst` |
| that `pacman` fix itself aborts with the same Python traceback | `snap-pac` (the snapshot hook) is a Python script, so broken Python kills the transaction that would fix it | restore just `math` and `cmath` from the cached older Python package (`bsdtar -xf <pkg> usr/lib/python3.*/lib-dynload/{,c}math.*.so`, then `sudo install -m755` them into `/usr/lib/python3.*/lib-dynload/`), then rerun the `pacman` command with hooks intact |
| `python3 -m venv` fails on Ubuntu | `python3-venv` not installed | `sudo apt-get install -y python3-venv` |
| `Address already in use` on 8000 | an old API process still holds the port. **Your new server did not start** — whatever answers on :8000 is the old one, with the old one's groups | `pgrep -af 'service/mai[n].py'` then `kill <pid>` — not `ss -ltnp`, which can name a wrapper. (The `[n]` stops `pkill -f`/`pgrep -f` matching the shell running the command.) |
| `npm: command not found` | Node not installed | Ubuntu `sudo apt-get install -y nodejs npm`; Arch `sudo pacman -S --needed nodejs npm` |
| dashboard loads but every panel errors | the API is not running | start it (§4 step 6); the header should read **Backend Online** |
| dashboard shows 0 paths | a fix is still applied from a rehearsal | click **Reset** |
| collector reports 2 declined, not 4 | the lab image predates the negative controls | `bash lab/down.sh && bash lab/up.sh` |
| `verifier check` cannot read the canary | the lab was built before the canary existed | `bash lab/down.sh && bash lab/up.sh` |
| `npm run dev` works but `npm run build` fails | dev mode skips type-checking | fix the reported TypeScript errors; always build once before demo day |

**No Docker at all?** The whole analysis still runs:

```bash
python3 collectors/collect.py --from-raw collectors/fixtures/lab_capture.json
python3 enumerator/pathfinder.py
```

That file is a real recording of a live lab run, so nothing downstream is faked.
Say so if you use it.

---

## 8. Cleaning up

```bash
bash lab/down.sh              # stop and remove the containers and networks
pkill -f 'service/mai[n].py'  # stop the API
# Ctrl-C the dashboard terminal
```

The lab keeps no state, so `down` then `up` is the complete reset.

---

Volunteering this is much stronger than being caught by it. (The `README.md` Section 9 lists the same two active technical boundaries.)
