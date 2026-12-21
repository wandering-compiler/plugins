### A new environment's first deploy passes the lease check

The control plane hands the ban set to its relays when it starts, instead of
one delivery interval (5 minutes) later, and retries a relay it did not reach
— one deployed in the same step and not answering yet — after 2 seconds,
doubling up to the interval. A relay with no set saved refuses every worker,
so in a new environment the deploy's lease check (`relay probe`, which sends no
set) found no worker within its two minutes and the first deploy failed. A
relay that kept its set in its identity directory was not affected.
