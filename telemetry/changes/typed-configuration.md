### Typed configuration

`compression` is an enum (gzip, none) and `sample_threshold` an int of at
least 0: `w17ctl secrets list --check` and `secrets fetch` refuse a value its
type refuses, and the binary refuses it at boot, naming the variable.
`compression` now matches exactly (it was read case-insensitively).
