# Reports

A server's members can report a message to the people who handle reports there (everyone whose role has **Handle reports**,
the owner included). It follows RFC 0001 section 17: nothing is escrowed, and the moderators check what they are shown.

**Reporting.** Right-click someone else's message and choose *Report message*. The report holds that one message's own key
(`msg_key[n]`, which opens only that message; for a message sealed for chosen people only, also the key of that inner seal), the
server's receipt, the sender's device certificate and a note. It is signed by the reporter's device and sealed to every device
of every moderator at that moment, inside the usual guild's report intake. The server stores it and cannot read it. A
moderator who gains the permission later cannot open reports filed before.

**Checking.** A moderator's computer opens the report with its own key, fetches nothing on the reporter's word, and runs the
checks of RFC 0001 section 17.3 against the server's own stored copy of the message: the receipt signature, that the envelope is
the receipt's, that the disclosed key opens it, the sender's device signature on the content, that the certificate chains to
the sender's account key log, and that the log agrees with the head the sender gossiped. Every check is listed in the report with
whether it passed.

**In place.** Home, then *Reports* lists them with every detail (reporter and whether their signature checked out, reason, note,
message IDs, each check). A message that a moderator could not read is also shown in its channel with a lock: green when every check
passed (the original sender's signature was verified through the chain of trust), red when something did not ("this may not be
original, please verify", with what failed).

**Limits.** Only a message you can read yourself can be reported; unencrypted (signed-only) messages are not reported because the
server already reads them. Messages sent before a device existed cannot be reported from it, because the key is not there to
disclose. Messages edited after being reported show the original, because the disclosed key is for the original.
