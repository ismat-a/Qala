# Virus scanning on upload

Every file uploaded to Storage can be scanned before its record is added. The scanner is a pluggable interface
(`qala_server::scan::VirusScanner`); Qala ships with two implementations.

| Setting | Scanner | When |
|---|---|---|
| `QALA_CLAMAV=host:port` | ClamAV (`clamd`, `INSTREAM` protocol, TCP) | Production |
| `QALA_SCAN=eicar` | Recognizes only the EICAR test string | Development and tests; the server will not start with `QALA_ENV=production` |

If neither is set, no scanning is done. `QALA_CLAMAV_TIMEOUT_SECS` (default 30) is the upper time limit for a scan.

## Behaviour

- The file is first written to a temporary location (size limit and digest happen here), then scanned.
- **Malicious:** `422 unprocessable` ("file contains malicious content"); the temporary file is deleted and no
  record is added. A warning is logged with the `qala::audit` target: project, bucket, scanner and signature
  name (the object name is not logged because it comes from the client).
- **Scanner unreachable / timeout / scanner error:** `503` (`Retry-After: 30`). Fail closed: an unscanned file is
  not accepted.
- Existing files are not rescanned; when the signature database is updated, old uploads need a separate scan
  (not available yet).

## Setting up ClamAV

ClamAV needs no key or account. Example (Debian / Ubuntu):

```sh
apt install clamav-daemon clamav-freshclam
# /etc/clamav/clamd.conf:
#   TCPSocket 3310
#   TCPAddr 127.0.0.1
#   StreamMaxLength 50M        # must not be smaller than QALA_STORAGE_MAX_BYTES
systemctl enable --now clamav-freshclam clamav-daemon
QALA_CLAMAV=127.0.0.1:3310 qala serve
```

If `StreamMaxLength` is smaller than the upload, `clamd` returns an error and the upload gets `503`. Have `clamd`
listen only on the local network; the protocol has no authentication.

With Docker: `docker run -d -p 127.0.0.1:3310:3310 clamav/clamav`.

## Another scanner

To add a commercial scanning API (one that needs a key), implement `VirusScanner` and plug it in with
`Storage::with_scanner`. `scan` takes the file path and returns `Verdict::Clean` / `Verdict::Infected(signature)`
or an error; an error rejects the upload with `503`.
