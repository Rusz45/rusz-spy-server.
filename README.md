# Rusz Spy Server — safe account backend

This server only implements authentication and account administration. It does not implement attack, spam, DDoS, Wi-Fi disruption, or command-and-control endpoints.

## Deploy
- Build command: `npm install`
- Start command: `npm start`
- Set environment variables privately in the hosting dashboard:
  - `OWNER_USERNAME`: your chosen CEO username (3+ characters)
  - `OWNER_PASSWORD`: a unique password of at least 12 characters
  - `PORT`: usually supplied by the host; otherwise 3000
- Persistent storage is required for `data/users.json`. Configure a persistent disk and set `DATA_FILE` to its mounted path if the host filesystem is ephemeral.

The initial CEO account is created on first start only when no CEO exists. Do not put real credentials in GitHub or share them in chat.

## Compatibility
- `POST /validate` — form fields `username`, `password`, `androidId`
- `GET /myInfo` — query `username`, `password`, `androidId`, `key`
- `GET /listUsers?key=...`
- `GET /userAdd?key=...&username=...&password=...&day=...&role=...`
- `GET /editUser?key=...&username=...&day=...`
- `GET /deleteUser?key=...&username=...`
- `GET /health`

The legacy APK sends credentials in URL query strings for some account-management calls. HTTPS is required. Prefer migrating those calls to POST in a future app update.
