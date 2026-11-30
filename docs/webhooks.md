# Incoming webhooks

A webhook lets a script (a build server, a monitor, a cron job) post plain text into one channel with nothing
but a secret URL. This is RFC 0001 section 18.2 as amended by the owner (amendment 29, now built).

## What it is, and what it is not

- It is **not an account**. It has no certificates and signs nothing. Its posts are plain text on the server,
  not end-to-end encrypted, and every client shows them marked **WEBHOOK - unverified**.
- The guild log records that a webhook exists: who made it, which channel, its name, and a SHA-256 hash of the
  token. The token is never stored. It exists in the URL, and in the maker's own encrypted profile so the list
  can show it again.
- Anyone holding the URL can post. If it leaks, revoke it: that is a signed `webhook_revoke` event, and the
  next post fails. Deleting the channel revokes its webhooks too.

## Using one

1. Give someone the "Manage webhooks" permission (a role toggle), or be the owner or an administrator.
2. Members panel, **Webhooks**: pick the channel, name it, **Create webhook**. Copy the URL.
3. POST plain text to it:

```sh
curl --cacert guild-root.pem -X POST --data 'build 42 passed' \
  https://my-server:7443/v1/guilds/<guild>/webhooks/<webhook>/<token>
```

A post is 1 to 2000 characters. Success is `204`. A wrong token, a revoked webhook and an unknown webhook all
answer `404`, so a probe cannot tell which webhooks exist. Posts are rate limited per channel (30 a minute) and
per guild (100 a minute).

## The certificate

Servers here do not use public certificate authorities; clients pin the server's own key. A script therefore
has to trust the server's certificate (`--cacert` above, with the guild server's `root.der` converted to PEM:
`openssl x509 -inform der -in root.der -out guild-root.pem`). The URL uses the first address in the server's
link; use another host from the link if the script runs somewhere the first does not reach.

## Limits

- Text only: no files, embeds, or usernames chosen by the poster.
- Webhook posts are numbered separately from encrypted messages and appear in the channel as they arrive.
- Members who join later see posts the server still holds, subject to the channel's read-history permission.
