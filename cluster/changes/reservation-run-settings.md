### A reservation carries settings for its run

`ReserveTaskReq` gains `run`: settings the reserver chose for the run, which
the relay hands to the worker with the call that redeems the grant, each as
the custom value `w17-cluster-run-<key>`. The relay's word alone reaches the
worker: any such value the caller sent is dropped. A relay forwards the keys
it knows — `cache-versions` and `cache-ttl`, the codegen output cache's
bounds, which the console's operator sets — and refuses a reservation naming
another, or a value over 64 bytes, with `RUN_SETTING_INVALID`, so a setting
is never silently lost. A reservation without settings is placed as before.
An older relay ignores the field, and its workers keep their own defaults.
