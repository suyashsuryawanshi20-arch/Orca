# ORCA Phase 5.1 — OIDC Provider Setup Guide

Configure any OIDC-compliant Identity Provider (Google Workspace, Microsoft Entra ID, Okta, Auth0, Keycloak) using **Authorization Code + PKCE (`S256`)**.

## Required Environment Variables (from Secret Manager)
```text
ORCA_ENABLE_LOCAL_LOGIN=0
ORCA_AUTH_SECRET=<32+-byte-random-secret>
ORCA_OIDC_ISSUER=https://<your-idp-issuer>
ORCA_OIDC_CLIENT_ID=<registered-client-id>
ORCA_OIDC_AUTH_ENDPOINT=https://<your-idp-authorize-url>
ORCA_OIDC_TOKEN_ENDPOINT=https://<your-idp-token-url>
ORCA_OIDC_JWKS_URI=https://<your-idp-jwks-url>
ORCA_OIDC_REDIRECT_URIS=https://<your-staging-host>/v1/auth/oidc/callback
```

## IdP Checklist
1. Register the exact HTTPS callback URL(s) — wildcard redirect URIs are rejected by `OidcConfig.from_env()`.
2. Require **PKCE `S256`** and disable implicit/password grant flows.
3. Include `openid email profile` scopes and ensure `email_verified` is returned (`true`).
4. Rotate signing keys normally — `JwksCache` automatically performs one forced refresh on unknown `kid`.
5. Keep `ORCA_ENABLE_LOCAL_LOGIN=0` in staging and production so local demo login always returns `403`.
