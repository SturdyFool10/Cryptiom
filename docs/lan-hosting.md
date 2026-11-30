# Hosting Cryptiom at home (LAN and port forwarding)

The common case: a machine at home runs Cryptiom, you and your household use it from the local network, and friends
outside reach it through a forwarded port. Everything below is supported and tested; this page is the checklist.

## What to forward

On the router, forward these to the machine, **using the same port number outside as inside**:

| What | Protocol | Default port |
|---|---|---|
| Identity Server (accounts, direct messages) | TCP | 7442 |
| Guild Server (servers and chat) | TCP | 7443 |
| Voice relay | **UDP** | 7444 |

The server prints a `port forward` line for each one when it starts. Skip the identity line if people use another
realm for their accounts, and skip the voice line if you do not want voice from outside.

## The config

Copy `docs/examples/home-lan.toml`. Three things matter:

1. **`listen = "0.0.0.0:..."`**, not `127.0.0.1`, or nothing but the machine itself can connect.
2. **`tls.hosts`** lists every name people use to reach it, the local one first, for example
   `["192.168.1.10", "home.example.org"]`. The server's certificate covers all of them and **the links it prints carry
   all of them**. A client tries them in order (two seconds each), remembers the one that worked, and uses it first next
   time. So the same link works from the sofa and from a coffee shop, and you never have to hand out two links.
3. **A fixed address for the machine.** Give it a DHCP reservation on the router, and use a dynamic DNS name for the
   public side if your provider changes your address. The names are inside the links you share, so changing them later
   means reissuing links. People already in a server keep working as long as one listed name still reaches it.

## Voice from both sides

The relay address in a call follows the address the client used to reach the server: on the home network the client
gets the local relay address, from outside the public one. Both come from `tls.hosts`.

## Things to know

* **Hairpin NAT.** Many routers will not let a device on the home network reach the public name of the machine next to
  it. That is why the local address is listed first: the home network never needs the public one.
* **Registration.** Leave it `invite-only` for a home server. Open registration limits sign-ups per network prefix, and
  everyone on your LAN shares one.
* **Other realms.** A guild accepts any realm except those you deny. Because your `tls.hosts` are all local, the server
  also accepts other realms on private networks (a second server in the house, say). If one of your hosts is a public
  name, that is switched off unless you set `allow_private_addresses = true`, so a stranger on the internet cannot make
  your server reach into your home network.
* **Trust is the link.** A client trusts a server because the link carried its key and certificate, not because of a
  public certificate authority. Only share links over a channel you trust.
* **The firewall** on the machine must also allow those ports.
