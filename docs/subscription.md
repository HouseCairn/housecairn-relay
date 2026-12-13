# Subscription

Family sync on the hosted relay is paid by an auto-renewable subscription bought in the App
Store or Google Play ([ADR 0006](https://github.com/HouseCairn/housecairn-mobile/blob/main/docs/adr/0006-subscription.md)
of the mobile repository, protocol section 3.5). **A self-hosted relay has nothing to do**:
`RELAY_REQUIRE_ENTITLEMENT` is `false` by default, and then the relay calls no store, refuses
no upload, deletes no space, and answers `state: none`. The code is in
`src/housecairn_relay/entitlement/`.

## What the relay keeps

One row per space (table `relay_entitlement`, a test lists its columns): the store (`apple`
or `google`), the SHA-256 of Apple's `originalTransactionId` or of the latest Google Play
purchase token of the chain, the product, the expiry, the state, the time of the newest
store information applied, and whether it is a purchase of Apple's Sandbox. Never a price, a
currency, a country, a store account, an e-mail, a receipt, a signed transaction or a
purchase token: they are verified, then dropped, and never logged. The hash is the one link
between a purchase and a space; the stores never learn the space (the app sets neither
`appAccountToken` nor `obfuscatedAccountId`).

## Products

| Store | Product | Plans |
| --- | --- | --- |
| App Store | group "Family sync": `app.housecairn.mobile.familysync.monthly`, `app.housecairn.mobile.familysync.yearly` | |
| Google Play | subscription `familysync` | base plans `monthly`, `yearly` |

Any other product is refused (400). Price and trial are set in the stores only.

## Routes

| Route | Body | Answer |
| --- | --- | --- |
| `POST /v1/spaces/{s}/entitlement` (token of the space) | `{"store": "apple", "jws": "<signedTransactionInfo>"}` or `{"store": "google", "product": "familysync", "token": "<purchaseToken>"}` | 200 `{"state", "expires"}`; 400 when the purchase does not verify; 409 when it pays for another space; 503 when the store cannot be reached |
| `POST /v1/stores/apple` | App Store Server Notification V2 (`{"signedPayload"}`) | 200; 400 when it does not verify |
| `POST /v1/stores/google` | Pub/Sub push of a Real-time developer notification, with its OIDC token | 200; 401 without the token, 403 when it does not verify |

The same purchase sent again by the same space (a restore on a new phone) answers 200 and
changes only its state. The store routes take no token of a space and have no rate limit per
address: the stores call from a few addresses and retry what is refused. Their signature or
OIDC token is checked before anything is read from the database, their bodies are at most
64 KiB (Apple) and 16 KiB (Google), and they answer 404 on a relay that does not take that
store.

**Apple.** The relay verifies the transaction with
[Apple's App Store Server Library](https://github.com/apple/app-store-server-library-python):
certificate chain up to Apple Root CA - G3 (with its revocation status, OCSP), signature,
bundle id (`RELAY_APPLE_BUNDLE_ID`) and environment (`RELAY_APPLE_ENVIRONMENT`; a Production
relay also takes Sandbox purchases, see [App Review and TestFlight](#app-review-and-testflight)).
It then reads the state with the App Store Server API (*Get All Subscription Statuses*) of the
purchase's environment and verifies the transaction Apple returns the same way: the state is
Apple's, not the phone's. Notifications are verified by the same library (bundle, app id,
environment) and carry the new status.

**Google.** The relay reads `purchases.subscriptionsv2.get` for its own package
(`RELAY_GOOGLE_PACKAGE_NAME`), so that a token of another app is unknown to Google, checks
the product and base plan, and acknowledges the purchase (Google refunds a purchase not
acknowledged within three days). A notification is accepted only with an OIDC token signed by
one of Google's published keys, issued by `accounts.google.com`, for
`RELAY_GOOGLE_PUBSUB_AUDIENCE` and the account `RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT`; the
relay then reads the subscription again, as Google requires. A new token that replaces
another (`linkedPurchaseToken`: an upgrade, a resubscription) stays with the space of the
chain, and cannot be attached to another. A notification about a token the relay does not
keep is ignored: the app sends new purchases itself.

**Replays.** A notification signed (Apple) or sent (Google) before the last information the
relay applied to that purchase changes nothing: a notification seen before is such a one.

### App Review and TestFlight

Apple's reviewer buys the subscription in Apple's Sandbox with the build that ships, and so
does every TestFlight tester. A relay that refused Sandbox purchases would fail the review.
So a relay with `RELAY_APPLE_ENVIRONMENT=Production` and `RELAY_APPLE_ACCEPT_SANDBOX=true`
(the default) works as Apple recommends: it verifies a transaction in Production first and,
only when the library answers that it is of another environment, verifies it again as a
Sandbox transaction, with the same root, the same bundle id and the same products. Any other
refusal stays a refusal.

- The entitlement is kept with `sandbox` set, and the relay reads its state from the Sandbox
  App Store Server API. A purchase never changes environment.
- A notification is verified the same way; a Sandbox notification changes only a Sandbox
  entitlement, a Production notification only a Production one, and a mix is ignored (200).
- The relay logs `sandbox purchase accepted` or `sandbox notification accepted`, without any
  identifier, so that they can be counted apart.

What it opens: any TestFlight tester of the app gets a Sandbox entitlement for a space without
paying. Apple renews Sandbox and TestFlight subscriptions at an accelerated rate and a limited
number of times, after which they expire, and the space then follows the `expired` state like
any other. To close it, set `RELAY_APPLE_ACCEPT_SANDBOX=false`: Sandbox purchases are then
refused (400) as before, and Sandbox notifications too. A relay with
`RELAY_APPLE_ENVIRONMENT=Sandbox` takes Sandbox purchases only, whatever this setting.

## States

| State | From | Uploads | Downloads |
| --- | --- | --- | --- |
| `active` | paid, or cancelled but paid until its expiry | open | open |
| `grace` | billing problem in the store's grace period (`expires` is its end) | open | open |
| `expired` | expired, billing retry without grace, on hold, paused | 402 `payment_required` | until `delete_after` |
| `refunded` | refunded or revoked (`expires` is the revocation) | 402 | until `delete_after` |
| `none` | no purchase attached | 402 | until `delete_after` |

Uploads are batches, snapshots and blobs. The membership log, key envelopes, push targets,
blob deletion and the deletion of the space stay open, so that a family can still manage
itself and leave.

`GET /v1/spaces/{s}/head` gives `entitlement`: `{"required", "state", "expires",
"delete_after"}`. `delete_after` is `null` while the state is `active` or `grace`, otherwise
30 days after the end of the subscription (`expires`), and never before 30 days after the
space was created: **a new space has 30 days to subscribe**. The app shows its notices at
7 days and at 1 day before. Once `delete_after` has passed, `manage.py prune_relay` (run by
the container once a day) deletes the space, its files included. The data on the phones is
never touched.

Turning `RELAY_REQUIRE_ENTITLEMENT` on for a relay that already holds spaces makes every space
created more than 30 days before without a subscription go at the next `prune_relay`.

## Setting up the hosted relay

The credentials are secrets of the hosted relay only, given as files or variables, never in
a repository.

**App Store Connect**

1. Create the subscription group and the two products above.
2. *Users and Access, Integrations, In-App Purchase*: generate a key for the App Store Server
   API; give the relay the `.p8` file (`RELAY_APPLE_KEY_FILE`), its key id
   (`RELAY_APPLE_KEY_ID`) and the issuer id (`RELAY_APPLE_ISSUER_ID`).
3. *App Information*: the Apple id of the app goes into `RELAY_APPLE_APP_ID`.
4. *App Information, App Store Server Notifications*: version 2, Production server URL
   `https://<relay>/v1/stores/apple`, and the same URL as Sandbox server URL: the relay takes
   the Sandbox notifications of App Review and TestFlight purchases
   ([above](#app-review-and-testflight)). With `RELAY_APPLE_ACCEPT_SANDBOX=false`, leave the
   Sandbox URL empty or point it at a relay with `RELAY_APPLE_ENVIRONMENT=Sandbox`.

**Google Play Console and Google Cloud**

1. Create the subscription `familysync` with the base plans `monthly` and `yearly`.
2. Create a service account in Google Cloud, invite it in Play Console (*Users and
   permissions*) with *View financial data* and *Manage orders and subscriptions*, and give
   the relay its JSON key (`RELAY_GOOGLE_SERVICE_ACCOUNT_FILE`).
3. Create a Pub/Sub topic, grant *Pub/Sub Publisher* on it to
   `google-play-developer-notifications@system.gserviceaccount.com`, and name it in Play
   Console (*Monetization setup, Real-time developer notifications*).
4. Create a push subscription of the topic to `https://<relay>/v1/stores/google`, with
   authentication on: a service account of its own (`RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT`)
   and an audience (`RELAY_GOOGLE_PUBSUB_AUDIENCE`, the URL itself is a good choice).
5. *Send test notification* in Play Console: the relay answers 200.

Then set `RELAY_REQUIRE_ENTITLEMENT=true`. The relay refuses to start when it requires the
subscription without the complete credentials of at least one store, or with a store set in
part.
