<p align="center">
  <img src="banner-github-social.png" alt="Omnius — gold hypercube with a blazing red eye" width="100%">
</p>

# Omnius Maxivisor

**One account. Every door in the house.**

Omnius Maxivisor is the account and identity layer that ties the Omnius family together: one login across Persona, Gather, Freeport, Beatstorm, Tephra, SongSense, Collab, and Vessara — and, eventually, "Sign in with Omnius" for other sites and apps, the way people use Google or Facebook login today, except the identity belongs to the user and the code is open. Credits, stats, usage, payments, and user/staff/dev messaging live here as modules around a small, hardened identity core. Payments are processor-hosted — Maxivisor never stores card numbers — and the credits ledger is append-only: internal credits only, no crypto. Maxivisor will also issue the scoped tokens for the planned Omnius Packet Protocol, the shared interconnect spec for the family (design stage).

## Cornerstones

- **Security above all** — this is the most rock-solid module Omnius makes. Standard protocols only (OIDC/OAuth 2.0, WebAuthn/passkeys), no home-rolled crypto, least-privilege scopes, full audit logs.
- **Modularity** — identity core stays tiny; credits, payments, messaging, and stats are separate modules that can be audited, replaced, or forked independently.
- **Interconnectivity** — every Omnius service speaks to Maxivisor the same way; third parties can too, with the user's permission.
- **Flexibility** — self-hostable, provider-agnostic, exportable. Your account is yours; take it and go.
- **Ownership** — portable identity and data export from day one. No harvesting, no lock-in, forks welcome.

## Age boundaries and terms

A Maxivisor account itself is general use, but Maxivisor carries the age-assurance signals the rest of Omnius relies on and never lowers another service's floor: services that generate with AI require 21+, non-generated adult material requires 18+, and general/SFW services have no Omnius age floor beyond any service-specific floor in Legal. Omnius-wide, the floors are: **AI generation is 21+**; **non-generated adult material is 18+**; and **general/SFW use has no Omnius age floor** (any age, subject to the law and any service-specific floor in the canonical terms). The canonical Terms of Service and Privacy Policy live in [Omnius Legal](https://github.com/Cere-Tech/Omnius-Legal) — if this document and Legal ever disagree, Legal wins.

## Status

Design stage. Architecture and threat model first; code second. That order is deliberate — measure twice, cut once.

## The Omnius family

Maxivisor is one part of [Omnius](https://github.com/Cere-Tech) — open tools you own, built by CereTech: Persona (characters), Gather (social), Freeport (game store), Beatstorm (music creation), Tephra (AI-DJ radio), SongSense (music packets for AI), Collab (the builder's go-between), Vessara (character-body packets), Maxivisor (identity), and [Legal](https://github.com/Cere-Tech/Omnius-Legal) (unified Terms and Privacy).

MIT licensed. By CereTech.
