### The provider client checks the address it dials

An endpoint whose host resolves to a link-local address (the cloud's metadata service), an unspecified or a multicast one is refused before anything is sent. Public, private and loopback addresses, and a proxy from `HTTPS_PROXY`, work as before.
