# OIDC PKCE Demo with Mock Microsoft Entra ID

This monorepo demonstrates Microsoft Entra ID style OpenID Connect Authorization Code Flow with PKCE, but the identity provider is fully mocked and runs locally.

It is educational. It does not integrate with real Microsoft Entra ID.

## Services

- `frontend`: Next.js app at http://localhost:3000
- `backend`: FastAPI app at http://localhost:8000
- `mock-entra`: FastAPI mock OIDC provider at http://localhost:9000

## Run

```bash
docker compose up --build
```

Then visit:

```text
http://localhost:3000
```

Demo credentials:

```text
Username: alice@example.com
Password: password123
```

Useful URLs:

- Frontend: http://localhost:3000
- Backend health: http://localhost:8000/health
- Mock Entra metadata: http://localhost:9000/.well-known/openid-configuration

## Login Flow

1. The user opens `http://localhost:3000/login`.
2. The user clicks `Login with Microsoft`.
3. The frontend redirects the browser to `http://localhost:8000/auth/microsoft/login`.
4. The backend creates a login transaction:
   - `state` protects the callback from CSRF.
   - `nonce` binds the later ID token to this login attempt.
   - `code_verifier` is a high-entropy secret kept by the backend.
   - `code_challenge` is `BASE64URL(SHA256(code_verifier))`.
5. The backend redirects the browser to the mock provider authorize endpoint at `http://localhost:9000/oauth2/v2.0/authorize`.
6. The mock provider checks for a `mock_idp_session` cookie.
7. If no mock provider session exists, the provider redirects to `http://localhost:9000/login`.
8. The user signs in with the demo credentials.
9. The mock provider sets `mock_idp_session` and returns to the original authorize request.
10. The mock provider creates a one-time authorization code and stores the PKCE challenge, nonce, redirect URI, client ID, scope, user, expiry, and used flag.
11. The mock provider redirects to `http://localhost:8000/auth/microsoft/callback?code=...&state=...`.
12. The backend validates `state`.
13. The backend exchanges the code for tokens by calling `http://mock-entra:9000/oauth2/v2.0/token` inside the Docker network.
14. The mock provider validates the code, client, redirect URI, expiry, single-use status, and PKCE verifier.
15. The mock provider returns an access token, refresh token, and a real RS256-signed ID token.
16. The backend fetches OIDC metadata and JWKS, then validates the ID token signature, issuer, audience, expiry, nonce, and tenant ID.
17. The backend maps the Microsoft identity to a local app user.
18. The backend creates its own local app session and sets an `HttpOnly` `app_session` cookie.
19. The backend redirects to `http://localhost:3000/profile`.
20. The frontend calls `http://localhost:8000/me` with credentials included and displays Alice's profile.

## Logout Flow

1. The user clicks `Logout` on `/profile`.
2. The frontend calls `POST http://localhost:8000/auth/logout` with credentials included.
3. The backend deletes the local app session and clears the `app_session` cookie.
4. The backend returns a mock provider logout URL:

```text
http://localhost:9000/oauth2/v2.0/logout?post_logout_redirect_uri=http://localhost:3000/login
```

5. The frontend redirects the browser to that URL.
6. The mock provider clears `mock_idp_session`.
7. The mock provider redirects back to `http://localhost:3000/login`.

If backend logout fails, the profile page shows a visible error. If the login/callback flow fails, the backend redirects to `/login-failed?reason=...`.

## PKCE

PKCE adds proof that the party redeeming the authorization code is the same party that started the login.

- `code_verifier`: a random secret generated for one login attempt and stored by the backend.
- `code_challenge`: `BASE64URL(SHA256(code_verifier))`.
- `S256`: the SHA-256 based challenge method used in modern OIDC clients.
- Authorize request: sends only `code_challenge`.
- Token request: sends `code_verifier`.

If an attacker intercepts the authorization code, the code alone is useless because the token endpoint also requires the matching `code_verifier`.

## Local App Session

Microsoft, or in this demo the mock provider, authenticates the user. The backend validates the ID token before trusting any identity claims. After validation, the backend creates its own local application session.

The frontend does not use the ID token as an app session. It calls the backend with the `app_session` cookie, and the backend decides whether the user is authenticated.

## Public and Internal URLs

Browser-facing redirects use `localhost`:

- `http://localhost:3000`
- `http://localhost:8000`
- `http://localhost:9000`

Backend-to-provider calls run inside Docker Compose and use the service name:

- `http://mock-entra:9000`

The mock provider publishes public metadata URLs because a real identity provider is browser-facing. The backend fetches metadata through the internal Docker URL, then rewrites provider token and JWKS URLs from public `localhost` to internal `mock-entra` for server-side calls. The ID token issuer remains the public issuer and is validated as:

```text
http://localhost:9000/mock-tenant-id/v2.0
```

## Production Differences

For production:

- Use real Microsoft Entra ID.
- Use HTTPS everywhere.
- Set cookies with `Secure=true`.
- Keep `HttpOnly` enabled for session cookies.
- Configure `SameSite` deliberately for your application shape.
- Use a persistent, shared session store.
- Use a real database for users and account linking.
- Rotate client secrets and store them in a secret manager.
- Validate issuer, audience, nonce, expiry, and tenant ID strictly.
- Handle group and role claims carefully; do not blindly trust broad claims.
- Add CSRF protection for state-changing requests.
- Implement proper CORS for exact origins and methods.
- Define refresh token and app session expiration policies.
- Do not store auth transaction data in memory in distributed production.
