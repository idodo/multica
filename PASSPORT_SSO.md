# Passport SSO for self-hosted Multica

Passport is an optional **web** sign-in method. It does not replace email-code or Google sign-in, and does not add a native desktop, CLI or mobile login flow. No changes to Passport's API or Multica's database schema are needed.

1. In Passport, register a separate application for each Multica environment. Set its redirect URI to the exact public Multica URL ending in `/auth/passport/callback`.
2. Set these variables in the Multica API process (use your secret store for the application secret):

   | Variable | Example / meaning |
   | --- | --- |
   | `PASSPORT_URL` | `https://passport.example.com` |
   | `PASSPORT_APP_KEY` | Registered application key |
   | `PASSPORT_APP_SECRET` | Registered application secret |
   | `PASSPORT_REDIRECT_URI` | `https://multica.example.com/auth/passport/callback` |
   | `PASSPORT_ACCOUNTS` | JSON object, e.g. `{"42":"person@example.com"}` |

3. Keep `FRONTEND_ORIGIN` set to the public Multica origin. Serve the login page, callback and proxied `/auth/passport/{status,begin,verify}` endpoints on that same origin. Use HTTPS except on loopback for local development.
4. Restart the API and open `/login`. The Passport button appears when the API configuration is valid.

The mapping keys are stable Passport user IDs (`data.id`), not email addresses, Feishu IDs, or `data.user_id`. Verify ownership before setting a mapping: it grants that Passport identity access to the matching Multica account. Unmapped identities cannot sign in through Passport. A mapped address with no local account can create one only under the existing Multica signup rules. Removing a mapping stops future Passport sign-ins but does not revoke existing Multica sessions.
