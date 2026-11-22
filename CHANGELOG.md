# Changelog

## 0.7.3 (2026-11-22)

- Refresh the bundled Composer dependencies without changing PHP compatibility. ([`2a12e55`](https://github.com/wpelevator/basement/commit/2a12e556747ffdb182f8961d98b6115048ab69af))

## 0.7.2 (2026-09-11)

- OAuth Pilot updates, and the Update Pilot plugin installed from the "Install" prompt, are now verified against the WP Elevator signing key. An update or install with a missing or invalid signature is refused.
- Fixed the Update Pilot registration using a `file` key where Update Pilot reads `plugin`, so Update Pilot ignored its license and signing keys.

## 0.7.1 (2026-09-10)

- Fixed client registration refusing an entire client id metadata document because it preferred `private_key_jwt`, which blocked ChatGPT. ChatGPT publishes `none` alongside that preference in `token_endpoint_auth_methods_supported` and then picks from the intersection with this server's advertised methods (MCP SEP-3149). Unsupported authentication methods are now dropped and `none` kept, as RFC 7591 allows, matching the grant-type handling added for Claude. A document left without `none` is still refused, and `private_key_jwt` is still not advertised or implemented.

## 0.7.0 (2026-09-05)

- Reorganised the profile screen's OAuth area into one **OAuth Applications** section, with a description of what it is, a **Configure** link to the plugin's settings for anyone who can manage it, and two tables beneath it. **Connected Applications** is the former Authorized Applications list, unchanged in what it does. **Connection Tokens** is new.
- **Connection Tokens** lists the access and refresh tokens behind those connections with the application, type, resource, scopes, a truncated family id, timestamps and one of four states: Active, Consumed, Expired or Revoked. Previously a connection that expired or was revoked simply vanished from the profile, with nothing saying which of the two had happened. The table has the **Active** and **All** views WordPress list tables use, with Active the default and All capped at the 200 most recent. It is read-only: revocation stays on the connection, which is the unit that ends one.
- **The Connected Applications table and the Status tab's active token count no longer count consumed refresh tokens.** `Tokens::get_active_for_user()` and `count_active()` filtered on revocation and expiry but not on consumption, while `Token::is_active()` checked all three, so a refresh token that had already been rotated away counted as live. Both now use the `is_active()` definition. Grant rows are unaffected in practice — a rotation mints a replacement pair in the same request — but the token counts drop to what is actually usable.
- The clients table's **Registered** column now names the administrator who added a client by hand, linking to their profile for anyone allowed to edit that account, instead of saying only `By an administrator`. Dynamic and metadata document registrations are unchanged, because neither has a user behind it, and a client whose owner has since been deleted still reads as `By an administrator`.
- The Revoke action in **Connected Applications** is now an inline destructive link rather than a button, matching how every other table in wp-admin offers a row action, and asks for confirmation first. It is irreversible: the application is disconnected immediately and has to be approved again.
- Both profile tables now show timestamps as relative time with the exact UTC value in a tooltip, instead of a raw `2026-09-05 14:22:07`.
- Added `wp oauth-pilot token-list`, filtered by `--user` or `--client`, showing active tokens unless `--all` is passed. The token hash is never reported.
- Fixed the dev client requesting obsolete scopes instead of the built-in `wp:rest` scope, which could prevent authorization with `invalid_scope`. Updated the refresh hint, test fixtures and scope documentation to distinguish broad WordPress access from explicitly enforced integration scopes.

## 0.6.0 (2026-09-05)

- **Breaking on multisite.** The three tables are now network wide, named from `$wpdb->base_prefix` and carrying a `blog_id` column, so a client registers once for a whole network instead of once per site. An agent known to one site is known to every site on the network, keeps its client ID and its secret, and never runs registration again. Authority is unchanged: every authorization and token row records the site it belongs to and every read of those two tables is filtered by it, so a token issued on one site does not resolve on another at all.
- **Upgrading a network whose plugin ran on a sub-site loses its data.** That site's rows are in its own prefixed tables, which this release stops reading. The network wide tables are created empty, the old tables are left untouched and can be dropped by hand, and every client has to register again and every user re-consent. A single site, and a network whose plugin ran on the main site, upgrade in place and keep everything: those tables are the same tables under the new name, and their existing rows are given the site they were issued for so no live token goes quiet.
- Revoking or deleting a client now reaches every site on the network, because the registration is a network wide record. A site that did not register a client is instead offered "Revoke access on this site", which ends that site's tokens and pending authorizations and leaves every other site working. The clients table gains a "Registered on" column, and `wp oauth-pilot client-list` a `blog_id` field.
- `wp oauth-pilot token-revoke` acts on the current site, which without `--url` is the network's main site, and takes a new `--all-sites` flag to act on the whole network. It reports which of the two it did.
- Removing a user from a site now revokes that site's tokens and deletes its pending authorizations for them, leaving their grants on other sites alone. Deleting the account itself clears their tokens and authorizations on every site. The per-site case was previously unhandled: a user removed from a site kept working tokens for it.
- Deleting a site from a network deletes its tokens and authorizations. Clients it registered are deleted only when no live token for them remains anywhere; any still in use are reassigned to the network so a deleted sub-site cannot take other sites' integrations down with it. Adding a site no longer runs an installer, because the tables already exist.
- Quotas on active dynamic and metadata document clients now count across the network, because that is what bounds the shared table. The cap on pending authorization requests stays per site.
- The schema version is recorded for the network rather than per site, so the install check stops running once per site. Schema version 3.

## 0.5.0 (2026-09-05)

- Fixed the consent screen refusing an entire authorization request when the approving user could not grant every scope in it, which locked lower-privileged users out of connections they could have made. An MCP client following the specification's scope selection strategy requests every scope the resource advertises, so a site offering both a read and a write scope turned away everyone without the write capability, dead-ending on "Your account is not allowed to grant the requested permissions" instead of connecting them read-only. Scopes the user cannot grant are now dropped at consent, as RFC 6749 permits for the request as a whole, and only a user who can grant nothing at all is refused. The narrowed set is what the screen lists, what the authorization code carries and what the token response reports.
- `oauth_pilot__user_can_grant_scope` returning false now drops that one scope from the grant instead of failing the whole request. A policy that must refuse the connection outright can deny every scope.

## 0.4.0 (2026-09-04)

- Fixed REST API authentication answering for routes that register their own protected resource, which rejected a valid token as issued for a different resource before the route ever ran. An MCP server nested under `wp-json` with its own scopes was unreachable with the very token OAuth Pilot had just minted for it, so a client completed consent and then failed on its first authenticated call. Authentication now resolves the deepest registered audience for the request URL and stands aside when that audience is not the shared REST one, leaving the route to authenticate its own tokens.
- Fixed a token minted for the shared `wp:rest` audience establishing its user on a route belonging to a different registered audience.

## 0.3.0 (2026-09-04)

- Fixed client registration refusing an entire client id metadata document because it advertised an extension grant this server does not implement, which blocked Claude and any other client whose published document lists `urn:ietf:params:oauth:grant-type:jwt-bearer`. Unsupported grants are now dropped and the supported ones kept, as RFC 7591 allows, and a client left without `authorization_code` is still refused.
- Fixed registration refusing a client that advertises response types beyond `code`, such as the OpenID Connect ones a client lists in the single document it publishes for every authorization server. Only `code` is registered, and a client that cannot use it is still refused.
- Fixed an authorization request being refused outright when its scope string carried anything this server had not registered, so a client asking for `offline_access` to obtain a refresh token, or sending the OpenID Connect scopes out of habit, could not connect at all. A scope request is now narrowed to what the resource and the client's own ceiling allow, as RFC 6749 permits, and refused with `invalid_scope` only when nothing can be granted, naming the scopes the resource does support. Scopes belonging to another resource are narrowed the same way instead of failing a request that also asked for grantable ones.
- Fixed a refresh request being refused when it echoed back a scope that had been ignored when the grant was made. Unregistered scopes are dropped before the check that a refresh may narrow but never widen a grant, which is unchanged.

## 0.2.1 (2026-09-04)

- Fixed the distribution build to include OAuth Pilot's Composer autoloader, preventing activation failures in standalone plugin installs.

## 0.2.0 (2026-09-04)

- Initial release: OAuth 2.1 authorization server with authorization code + PKCE S256, refresh token rotation, Dynamic Client Registration, token revocation, RFC 8414 and RFC 9728 discovery metadata, and a bearer token validation API for MCP servers and other protected resources.
- Client ID Metadata Documents (CIMD), the client registration mechanism the MCP 2026-07-28 specification recommends in place of the now-deprecated dynamic client registration: an HTTPS URL as the client_id whose self-published metadata document the server fetches, validates, caches and rate limits. Advertised as `client_id_metadata_document_supported` in the authorization server metadata; configurable with the `oauth_pilot__cimd_enabled` and `oauth_pilot__cimd_limits` filters. Schema version 2 adds the metadata URL, hash and cache timestamps to the clients table and is installed automatically.
- Browser-based OAuth client playground for manually exercising discovery, DCR, CIMD, consent, PKCE token exchange, refresh rotation, revocation, and authenticated REST requests against a WordPress site.
- Fixed CIMD response-header parsing for live WordPress HTTP responses, whose headers use a case-insensitive dictionary rather than the arrays returned by test fixtures.
- Settings are stored as one option per setting (`oauth_pilot__*`) instead of a single serialized array, each registered with its own type, default, sanitizer and REST schema, so every one of them is individually readable and writable on `/wp/v2/settings`.
- Dynamic client registration now ships disabled. It is deprecated in favor of Client ID Metadata Documents, and a new site no longer exposes an unauthenticated endpoint that writes client rows.
- CIMD metadata documents are capped at 5 KB and fetched through `wp_safe_remote_get()` with `limit_response_size`, so an unauthenticated authorization request cannot make the site buffer a large response.
- A CIMD refresh that changes redirect URIs or grant types now revokes the client's tokens and pending authorizations, so a reassigned or compromised client domain cannot inherit consent granted to the previous controller. Expired metadata is never served after a failed refetch.
- The consent screen leads with the application's self-claimed name attributed as such - `Application named “Name” wants to access this site as you (user with role Role)` - and names the account and role the grant would be made with. The client ID metadata document and loopback redirect notices are gone; only the warning that a dynamically registered client was never reviewed by an administrator remains, carrying core's own `notice-error` class. Permissions requested is a real heading, the screen stops duplicating core's `backtoblog` element ID, and long client identifiers wrap inside the form instead of overflowing it. Its styles load from `css/consent.css` and add no colors, so whatever a site does to restyle its login page continues to apply.
- Rate limit windows are anchored at the first attempt instead of being extended on every request, which previously let continued requests keep a public client blocked indefinitely. With a persistent object cache the counter is now an atomic increment.
- Authorization requests are rate limited per IP, per client and site-wide, with an exact quota on pending rows.
- Optional REST bearer authentication uses the canonical WordPress REST resource and one `wp:rest` authentication scope for every non-protocol REST route, including routes registered by plugins. It advertises resource metadata on authentication errors, establishes the represented WordPress user, and leaves authorization to each endpoint's normal permission callback instead of inferring access from the HTTP method.
- The optional MCP Adapter integration discovers registered REST transport endpoints and gives each route its own OAuth audience while sharing the authentication-only `wp:rest` scope. OAuth Pilot establishes the WordPress user; MCP Adapter keeps responsibility for transport and ability authorization.
- The dev client validates a per-process CSRF token and the request origin on every state-changing route.
- The admin screen is split into standard WordPress nav tabs: **Settings** carries the configuration form, **Clients** carries the clients table and the form that adds one, and **Status** reports what the server advertises and serves. Settings is the default tab, and client actions return to the Clients tab.
