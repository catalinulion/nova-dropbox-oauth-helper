# NOVA Dropbox OAuth Helper

A small, static browser helper for obtaining a Dropbox refresh token using OAuth 2.0 Authorization Code + PKCE (S256), with no registered redirect URI. It is intended for a one-time credential bootstrap on a trusted device.

## Current status

- Source files are committed to the `main` branch.
- The helper has **not** been deployed to GitHub Pages.
- No OAuth flow has been run and no Dropbox credentials have been entered.
- The browser token exchange has **not** been tested against Dropbox from Safari or another browser. Do not use this helper for a live token until that test is completed.
- A dependency-free Node.js automated test suite is included on the review branch; the GitHub Actions test job passes.
- An independent security review has not yet been completed.

## Files

- `index.html`: interface and restrictive Content Security Policy.
- `app.js`: PKCE verifier/challenge generation, authorization URL, and token exchange.
- `styles.css`: responsive styling.
- `tests/app.test.cjs`: automated checks for PKCE construction, request parameters, error handling, safe rendering, storage boundaries, and page security controls.
- `.github/workflows/test.yml`: runs the test suite on pushes and pull requests.

## OAuth flow

1. The browser generates a random PKCE verifier using Web Crypto.
2. It computes an S256 challenge and stores the verifier in the current tab's `sessionStorage`.
3. It opens Dropbox authorization with the public app key, requested scopes, `response_type=code`, and `token_access_type=offline`. No `redirect_uri` is sent, so Dropbox displays a one-time code for manual copy.
4. The page posts the code, app key, and verifier to Dropbox's `/oauth2/token` endpoint.
5. If Dropbox returns a refresh token, the page displays it for manual copying into the private NOVA repository's `DROPBOX_REFRESH_TOKEN` Actions secret.

The app key is public. **Never enter a Dropbox app secret.** The page does not send the refresh token to a server, GitHub, analytics, or ChatGPT.

## Dropbox app requirements

The Dropbox app must be configured as a public client that supports PKCE. The helper requests these scopes:

- `account_info.read`
- `files.metadata.read`
- `files.content.read`
- `files.content.write`

These match the existing NOVA Dropbox integration's intended access. Confirm the app's permissions and access type in the Dropbox Developer Console before authorizing.

## Deploying a review-approved version

1. In this repository, open **Settings → Pages**.
2. Under **Build and deployment**, choose **Deploy from a branch**.
3. Select branch `main` and folder `/(root)`, then save.
4. Wait for GitHub Pages to report a successful deployment.
5. Verify the published page and compare its source with the reviewed files in this repository before entering any credentials.

Do not deploy or use this helper until the source has been reviewed and the browser exchange has been tested safely. A public repository and GitHub Pages site can be changed by anyone with sufficient write access; review future changes before every use.

## Security notes and limitations

- PKCE protects the authorization code exchange from requiring a client secret; it does not make a compromised helper page safe.
- The PKCE verifier is kept in tab-scoped session storage until exchange. Keep the authorization and return steps in the same browser tab/session.
- The refresh token is displayed in the page and can be copied to the clipboard. Clear it from the page and clipboard after saving it in GitHub Actions.
- Do not use a shared device or public Wi-Fi you do not trust.
- The page uses no third-party scripts, libraries, analytics, images, fonts, backend, cookies, or local storage.
- The Content Security Policy restricts scripts/styles to this origin and network connections to Dropbox's API host. GitHub Pages may add hosting headers independently.
- Browser CORS behavior for Dropbox's token endpoint and iOS Safari compatibility remain unverified. A failed CORS request must not be worked around by sending the code, verifier, or token to an unreviewed proxy.

## References

- [Dropbox authorization documentation](https://docs.dropboxapi.com/dropbox-api/docs/get-started/authorization)
- [Dropbox OAuth guide](https://docs.dropboxapi.com/dropbox-api/docs/oauth)
- [Dropbox PKCE explanation](https://dropbox.tech/developers/pkce--what-and-why-)

## Scope boundary

This repository is separate from `catalinulion/NOVA`. It must not contain NOVA source, archive files, Dropbox tokens, app secrets, continuity records, or GitHub Actions secrets. Creating or deploying this helper does not authorize changes to the private NOVA repository or its credentials.
