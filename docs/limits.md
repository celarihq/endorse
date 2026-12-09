# How fast endorse calls a service

With several files at once, endorse keeps its calls to each service within limits:

| Calls to | At once | Tries of one request | First wait | Longest wait asked for |
| --- | --- | --- | --- | --- |
| Certum SimplySign, per key | 1 | 3 | 1 s | 30 s |
| Azure Artifact Signing, per certificate profile | 4 | 3 | 1 s | 30 s |
| Each timestamp server | 2 | 3 | 1 s | 30 s |
| A key file | no limit in endorse; on a server, one for each processor, up to 64 | - | - | - |
| A signing server, all its keys together | 16 | - | - | - |

A certum or azure profile changes its provider's with `concurrent`, `retries`, `retry_wait` and `max_wait`; the same names in the profile's `[timestamp]` table change its timestamp servers'. A certum profile also takes `batch`: how many digests one Certum task may carry. A file profile takes `concurrent` alone. A token (`pkcs11`) signs one at a time, so `concurrent` there is an error, as is any of the four with another provider. The server's own limit is `concurrent` in its `[server]` table, from 1 to 256.

On a signing server, a key's limit is shared by everyone who signs with it, not given to each.

```toml
[profiles.azure]
# ...
concurrent = 2          # signatures in progress at once, 1 to 64
retries    = 5          # tries of one request, up to 10
retry_wait = "500ms"    # the wait before the second try; it doubles after. Up to 60 s
max_wait   = "1m"       # the longest wait the service may ask for. Up to 10 minutes

[profiles.azure.timestamp]
concurrent = 1

[profiles.certum]
# ...
batch = 8               # certum only: digests one task may carry, 1 to 64. 16 unless set
```

- `retries` counts every try, the first included, both for a provider and for timestamps (`--timestamp-retries` too), up to 10; 0 or 1 means no second try. A provider's request is tried again when the service says to slow down (HTTP 429), and its polls after HTTP 503 too. Times are written as `"500ms"`, `"2s"`, `"1m"` or `"2h"`; zero is an error.
- When a service asks for a wait (`Retry-After`), every call to it waits, and the wait asked for replaces the next one endorse would make. One that asks for longer than `max_wait` gets no more tries: the error says how long it asked for, and a timestamp request moves on to the next server.
- Certum runs one task at a time unless `concurrent` says otherwise. One task can carry several digests, up to `batch`: the digests asked for while a task is in flight go together in the next, so a run of many files makes few tasks, and none waits for others to join it. `batch` is 16 unless set: that many in one task has been tried against the live service, and more hasn't. The first signature of a run goes alone, so 17 files make two tasks.
- With `-v`, `sign` ends with a line for each Certum or signing-server key saying what it was asked for, such as `release: 12 signatures in 3 tasks` or `codesign: 4 signatures in 2 requests`.
- The limits hold within one run of endorse. Two runs at once each keep their own, so together they may make twice as many calls. Sharing limits between runs is the signing server's job (`provider = "remote"`, [Signing through a server](server.md)).
