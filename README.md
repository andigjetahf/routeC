# routeC — Policy & RBAC Engine (CT 143 — 192.168.200.43:4002)

Shërbimi **internal-only** Policy Decision Point (PDP) dhe burimi i vetëm i së vërtetës (SSOT) për rolet dhe lejet e deleguara brenda klubeve (`route.*`). Nuk ekspozohet kurrë përmes `gatewayC`.

## Konfigurimi & Ngritja

```bash
cp .env.example .env
# Plotesoni DATABASE_URL (route_user), REDIS_URL (DB 1) dhe INTERNAL_SERVICE_TOKEN
docker compose up -d --build
```

## Hierarkia e Vlerësimit RBAC

1. **Archived Guard (prioritet absolut)**: Nëse `club_status === 'archived'` dhe veprimi është shkrim/modifikim/dorëzim/vlerësim (përveç `system`/`report`), kthehet `allowed: false, reason: 'CLUB_ARCHIVED'` edhe për `Admin` dhe `Mesues`.
2. **Global Role (`school_role`)**: `Admin` ka akses të plotë; `Drejtoria` ka lexim/raporte globale (`report.read`, `audit.read`, `club.read*`, `project.read*`, `year.read`, `material.read` përveç `draft`/`scheduled`).
3. **Public / Non-Club Actions**: `school_public` lejohet për lexim nga të gjithë rolet e autentikuara; veprimet pa `club_id` kontrollohen me `route.role_permissions`.
4. **Club Role & Delegated Overrides**: Lexon `route.club_role_assignments` aktive (`expires_at IS NULL OR expires_at > NOW()`) dhe `route.user_club_permission_overrides` (`allow` zbatohet vetëm kur `is_delegable = true`; **`deny` ka gjithmonë përparësi**).
5. **Visibility & Ownership**: `draft`/`scheduled` kërkojnë `material.read_draft` / `material.upload` / `material.publish`; veprimet e projektit respektojnë `is_team_member`.

## Cache Redis DB 1 (Graceful Fallback)

- Përdor **version-stamped keys** (`rbac:ver:global`, `rbac:ver:club:<clubId>`, `rbac:ver:user:<userId>`) — invalidimi është **O(1)** me `INCR` pa `KEYS`/`SCAN`.
- Nëse Redis DB 1 nuk përgjigjet, `routeC` log-on `warn` dhe kthehet direkt te PostgreSQL (`route.*`) pa bllokuar platformën.

## Endpoints (të gjitha me `X-Internal-Service-Token`)

- `POST /internal/rbac/check`
- `POST /internal/rbac/batch-check` *(deri 50 kontrolle)*
- `GET /internal/rbac/clubs/:clubId/assignments`
- `PUT /internal/rbac/clubs/:clubId/assignments/:userId` *(validon `is_delegable = true`, auditon në `route.policy_audit_logs`, invalidon cache)*
- `DELETE /internal/rbac/clubs/:clubId/assignments/:userId` *(revokon rolin, auditon, invalidon cache)*
- `POST /internal/rbac/cache/invalidate`
- `GET /healthz`, `GET /readyz` *(PG + Redis)*
