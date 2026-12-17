# Exposure Stage 1

Build and run:

```sh
docker build -t exposure-stage-1 stage-1
docker run --rm -p 8000:8000 -e PORT=8000 -v exposure-data:/data exposure-stage-1
```

To use a different host/container port, pass the same value to `PORT` and the mapping:

```sh
docker run --rm -p 9010:9010 -e PORT=9010 -v exposure-data:/data exposure-stage-1
```

The service listens on `0.0.0.0:$PORT` (default `8000`) and stores durable state in
`/data/exposure.db`. It has no runtime network dependency.

The image creates its shared signing key at build time in `/app/.exposure-signing-key`,
so containers from the same image can exchange exports. For a separate deployment, set
`EXPOSURE_SIGNING_PRIVATE` to an operator-managed key. Without either setting, a local
install generates a random key and persists it in SQLite metadata outside exported state.

Basic smoke test:

```sh
curl http://localhost:8000/health
curl -X POST http://localhost:8000/_test/reset \
  -H 'Content-Type: application/json' \
  -d '{"teams":[{"team_id":"t1","token":"team-token"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3]}],"feed_token":"feed-token","scanner_token":"scan-token","ops_token":"ops-token"}'
```

State-changing protected calls use the reset token and an idempotency key. Retrying the
same key and body replays the original response without creating a second release:

```sh
curl -X POST http://localhost:8000/releases \
  -H 'Authorization: Bearer feed-token' \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: release-libz-1' \
  -d '{"package":"libz","version":"1.0.0","day":0}'
```

Export and restore the complete state (including idempotency records) with a shell capture:

```sh
curl http://localhost:8000/_test/export > exposure-state.json
curl -X POST http://localhost:8000/_test/import \
  -H 'Content-Type: application/json' \
  --data-binary @exposure-state.json
```

The SQLite database is kept in `/data`. To verify persistence across an abrupt container
restart, start with the named volume, create state, stop the container without a graceful
shutdown, then start the same volume again and repeat the authenticated `GET` or export:

```sh
docker run -d --name exposure-stage-1 -p 8000:8000 -e PORT=8000 \
  -v exposure-data:/data exposure-stage-1
curl http://localhost:8000/health
docker kill exposure-stage-1
docker rm exposure-stage-1
docker run -d --name exposure-stage-1 -p 8000:8000 -e PORT=8000 \
  -v exposure-data:/data exposure-stage-1
curl http://localhost:8000/_test/export
```
