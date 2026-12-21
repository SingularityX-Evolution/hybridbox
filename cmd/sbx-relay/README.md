Local relay
===========

Build `./cmd/sbx-relay`, then run:

```sh
sbx-relay --http 127.0.0.1:0 --stun 127.0.0.1:0 --region /private/tmp/sbx-region.json
```

The command creates real loopback DERP and STUN listeners. The HTTP endpoint uses
an ephemeral TLS certificate; its region is marked for local test trust. Both
addresses must name the same explicit loopback IP. `--region` writes public region
metadata atomically. Pass that region to the node transport; tailcat embeds it in
its connection address, so clients need no public relay. SIGINT/SIGTERM closes the
listeners and existing relay connections.

This command is intentionally a local development service. Production relay
deployment requires a reachable address, a verified TLS certificate, and the
separate cross-NAT acceptance tests.
