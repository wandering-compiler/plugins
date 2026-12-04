### A deploy takes a real lease before traffic moves

The deploy block gains a check (`deploy.verify`, w17 platform 1.20). Once the
project's new version is healthy, and before traffic switches to it, the
deploy runs `relay probe` on that version's network. The probe takes one real
lease the way the control plane and a caller do: it calls ScheduleTask with
the control plane's certificate at the registered management address, dials
the address the grant names, and redeems the ticket with a health call to a
worker. When any step fails, the deploy fails and the version that was live
stays live. Before, a deploy checked only that the worker was admitted, and a
relay no caller in the stack could reach went out green.

Every worker on `lib/workerconn` now answers `grpc.health.v1` on its tunnel,
unless the project registers its own health service, which then answers
instead. `relay probe` runs anywhere: `--management`, `--relay-fingerprint`
and `--identity` (the control plane's identity directory).

The plugin now requires w17 platform 1.20.
