# Ansible

Makes a fresh machine a voltius host, and moves production onto it. Replaces
`scripts/bootstrap-host.sh`, which was never run end to end and had two faults this
does not: it wrote systemd units without `sudo` while refusing to run as root, and it
started `dump-mirror` against an empty `backups/`, whose first `rclone sync` deletes
every mirrored dump in R2.

Requires `ansible-core` on the controller. No collections, no Python modules on the
targets: every docker step is the CLI.

Nothing here is tied to a cloud. A target is any Ubuntu 24.04 host reachable over SSH —
`infra/oci` creates the one production happens to run on, and `infra/README.md` says
what a host from anywhere else has to satisfy.

## Inventory

Copy `inventory.example.yml` to `inventory.yml` (gitignored) and give each host its
private address. The controller is whichever machine holds `voltius-tofu` — its
OpenTofu state is the one that matters.

## Prepare a host

```sh
ansible-playbook site.yml -l newhost
```

Installs docker, age and rclone, creates the `cloudflare` network on the fixed
`172.22.0.0/16` (`TRUSTED_PROXIES` names it), lays out the sparse checkouts, builds the
pg-walg images and installs the connector compose file. It refuses to touch a host
where `voltius-server` is running, starts nothing, and reports which secret files are
still missing.

## Rehearse

```sh
ansible-playbook rehearse.yml -e voltius_target=rehearsal
# or, without a terminal to paste into:
ansible-playbook rehearse.yml -e voltius_target=rehearsal -e voltius_age_key_file=/dev/shm/age.key
```

Unpacks the secrets bundle, restores production into a throwaway volume, counts the
tables and migrations, then deletes the copy and the secrets. **`archive_mode=off`
throughout**, and no base-backup, backup-watch, dump, dump-mirror, server or tunnel: a
rehearsal must not write to R2 or answer to the world. It refuses to run on a host that
has a `voltius-server` or `voltius-lb` container.

### Last migration drill: 2026-09-22

Phases 1–6 run between two throwaway A1 instances, production untouched: freeze,
`pg_switch_wal`, archive wait, source stack stopped, restore, promote, server started. The
target came up with 32 tables, 335 users, migration 42, on timeline 3, answering `/health`.
It took five attempts, and each failure was a fault worth finding — see PR #53.

Phase 7 is still unproven and cannot be drilled: pointing `api.voltius.app` somewhere is
the one step with no throwaway equivalent.

### Last rehearsal: 2026-10-05, Hetzner

Passed on a throwaway `cpx22` (x86_64, `fsn1`) created by `infra/hetzner`, from bare Ubuntu
24.04: `site.yml`, then a restore of production's aarch64 archive out of R2 — 36 tables,
migration 52, 0 failed, recovery point seconds behind production. A second restore ran
`amcheck` (`heapallindexed`) over all 276 b-tree indexes, clean. Production was untouched
and the host, firewall and key were destroyed afterwards.

### Rehearsal before that: 2026-09-22

Passed on a throwaway 1 OCPU / 6 GB A1 instance created by `var.hosts`, from bare Ubuntu 24.04:
`site.yml`, then a restore of production out of R2 — 32 tables, migration 42, 0 failed, matching
the manual drill. Production was untouched: `archive_mode=off`, nothing that writes to R2 started,
and the source host was never contacted. The instance was destroyed afterwards.

## Drill the move itself

`rehearse.yml` proves a host can be built and a backup restored. It does not prove
`migrate.yml`, whose freeze, WAL handover and cutover only ever run during a real move.
To run those without users noticing, migrate two throwaway hosts:

```sh
tofu apply   # var.hosts: drill-a and drill-b
ansible-playbook site.yml -l 'drill-a,drill-b'
ansible-playbook drill-seed.yml -e voltius_target=drill-a \
  -e voltius_age_key_file=/dev/shm/age.key -e voltius_drill_prefix=voltius-drill
ansible-playbook migrate.yml -e voltius_source=drill-a -e voltius_target=drill-b \
  -e voltius_cutover=false
```

`drill-seed.yml` reads production's prefixes exactly once, for the base backup that seeds
drill-a, then repoints that host under `voltius-drill/` and asserts none of production's
prefixes is named any more. The isolation is by prefix rather than by bucket because the
R2 credentials are scoped to one bucket and cannot write to another. The watchdog
heartbeat is cleared, so a drill cannot report production healthy.

`-e voltius_cutover=false` never starts the API tunnel's connector on drill-b, which means
handing the tunnel over is the one step a drill cannot prove. Destroy both hosts and empty the drill bucket afterwards.

## Move production

```sh
ansible-playbook migrate.yml -e voltius_source=oracle -e voltius_target=newhost
```

Eight phases; downtime runs from 4 into 6 and is about five minutes.

1. Preflight: source healthy, backups listed, target prepared, idle and roomy.
2. Secrets: prompts for the age key, unpacks the bundle on the target, deletes the key.
   The key is written to `/dev/shm` and nowhere else. Stops here if the bundle's
   `SERVER_TAG` is not the image the source runs: the bundle is stale, re-pack it.
3. Copies `backups/` to the target, before anything can sync an empty directory.
4. **Downtime starts.** Stops the server and the API tunnel connector, closes the WAL
   segment, waits for the archiver to catch up, then stops the source database stack
   **for good**.
5. Restores the newest base plus WAL onto the target and promotes it.
6. Starts the server, then the connector. **Downtime ends** when it registers.
7. Checks `https://api.voltius.app/health/deep` from the controller.
8. Waits for the backup watchdog's first heartbeat.

The second instance is switched on by `ALLOW_MULTIPLE_INSTANCES=true` in `.env.prod`: phase 4 stops
`voltius-server-b` on the source where it exists, and phase 6 starts `server-b` on the target when
the switch is on.

The source database stack must stay stopped. Once the target promotes, both would
archive to the same R2 prefix, on diverging timelines.

## The API tunnel

`api.voltius.app` always points at the `voltius-api` tunnel; DNS never changes in a move.
The host that serves it is the one running that tunnel's connector, and there must only
ever be one — two connectors split the traffic between their hosts. `tasks/api-connector.yml`
refuses to start one while Cloudflare lists a connection from anywhere else.

To start it outside a move — the first time, or after removing it:

```sh
ansible-playbook connector.yml -e voltius_target=oracle
```

Adopting it on a host the API still reaches through the shared `oracle` tunnel is two
steps, in this order: `connector.yml` against that host, then `tofu apply` in
`voltius-tofu/infra/cloudflare` to point the CNAME at `voltius-api`. Both tunnels reach the
same server, so the switch drops nothing. The `voltius-api` tunnel enters at `voltius-lb`, so
`connector.yml` wants both `voltius-server` and `voltius-lb` healthy.

## Rollback

Before the target promotes in phase 5: remove its `voltius-restore` container, then start
the source's database stack, `voltius-server` and `cloudflared-voltius-api` (`voltius-lb` was
never stopped). Nothing has
moved.

After it: stop the target's connector and database stack, then start the source's —
but every write made on the target since the cutover is lost. Past a few minutes, roll
forward instead.
