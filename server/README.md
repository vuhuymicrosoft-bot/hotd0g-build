# hotd0g license server

Small dependency-free Python server that issues and checks activation keys for
the hotd0g app, plus a browser admin page. It listens on localhost and can be
exposed through a Cloudflare trycloudflare quick tunnel.

```
server/
├── license_server.py   HTTP server + SQLite store (stdlib only)
├── admin.html          admin page: mint, list, revoke, delete keys
├── config.json         created on first run (admin token, HMAC secret)  [gitignored]
├── license.db          created on first run (keys, activations)         [gitignored]
├── payload/Accounts3.dat  encrypted payload served after authorization   [gitignored]
└── .bin/cloudflared    downloaded tunnel client                        [gitignored]
```

## Run

```sh
python3 -I server/license_server.py --port 8765
```

On first run this creates `server/config.json` and prints the admin token:

```
hotd0g license server
  listen:  http://127.0.0.1:8765
  admin:   http://127.0.0.1:8765/admin
  token:   <admin token>
```

Open `http://127.0.0.1:8765/admin`, paste the token, save. Generate keys there;
each key allows a configurable number of devices (default 3).

## Expose it with trycloudflare

```sh
server/.bin/cloudflared tunnel --url http://127.0.0.1:8765 --no-autoupdate
```

cloudflared prints the public URL, e.g.

```
https://random-words-here.trycloudflare.com
```

The admin page is at `<public-url>/admin`; the app talks to `<public-url>`.
Quick tunnels are ephemeral: the hostname changes on every restart, and the
tunnel only exists while cloudflared and the Python server are running.

## API

Public:

| Method | Path            | Body                              | Result |
|--------|-----------------|-----------------------------------|--------|
| GET    | `/health`       | —                                 | `{"ok":true,...}` |
| POST   | `/api/activate` | `{"key","device","app"}`          | `{"ok":true,"token",...}` |
| POST   | `/api/payload`  | `{"key","device","token","ts","sig"}` | signed encrypted payload |
| POST   | `/api/validate` | `{"key","device","token"}`        | `{"ok":true}` |
| POST   | `/api/deactivate` | `{"key","token"}`               | `{"ok":true}` |

Admin (header `X-Admin-Token: <token>`):

| Method | Path                | Body                          | Result |
|--------|---------------------|-------------------------------|--------|
| GET    | `/api/admin/keys`   | —                             | keys + activations |
| POST   | `/api/admin/keys`   | `{"count","max_devices"}`     | new keys |
| POST   | `/api/admin/revoke` | `{"key","revoked":true}`      | revoke / restore |
| POST   | `/api/admin/delete` | `{"key"}`                     | delete key + activations |

Errors are `{"ok":false,"error":"..."}` with HTTP 4xx. Activation binds a key to
an opaque device id (`identifierForVendor`) and returns a 32-hex token; the app
stores the token and revalidates on launch. A revoked key fails activate and
validate.

The encrypted payload is not bundled in the iOS app. Deploy it separately as
`server/payload/Accounts3.dat`; `/api/payload` serves it only after validating
the signed key/device/token tuple and checking the activation is still active.

## App side

In the app: **License → Server**, paste the public URL, then enter a key from
the admin page. Leaving the server field empty switches the app to offline
validation of the embedded HMAC — the keys `tools/keygen.py` mints — which is
useful for testing but bypasses the server and its revocation.

## Notes

- The quick tunnel is public: anyone with the URL can call `/api/activate`.
  Keys must be issued here, so this only exposes a key-guessing surface, but do
  not put anything else behind this tunnel.
- `config.json` holds the admin token and the HMAC secret; keep it private.
- To start over: stop the server, delete `license.db*`, restart. Delete
  `config.json` as well to rotate the admin token and secret.
- The default HMAC secret matches `tools/keygen.py`, so offline keys and
  server-minted keys are the same format.
