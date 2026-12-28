---
id: ADR-0019
title: Settings Travel Between Gateways for Display Only, Secrets Never Do
scope: gateway
status: accepted
date: 2026-12-28
supersedes: ""
summary: Gateways of a cluster may show each other their settings, so the dashboard can say where they differ. No gateway takes a setting of a Caddyfile from another one, and a value that could be a secret stays where it is.
---

# ADR-0019: Settings Travel Between Gateways for Display Only, Secrets Never Do

## Context

Every gateway of a cluster has a Caddyfile of its own, written by the deployment. `contracts/cluster.md` said "No configuration travels (D32)": a gateway told the others a checksum and nothing else. So the dashboard could say that a gateway differs and not in what. A value in the Caddyfile of one gateway also makes a change in the dashboard void there, and nobody sees it.

## Decision

1. **For display only.** Gateways of a cluster answer each other which settings are in force on them. No gateway stores, applies or decides anything by such an answer. The Caddyfile and `rules.d` stay with the deployment of each server.
2. **Shown is what is on a list.** The settings in `schild { … }` are known, and one that can hold a secret is marked in the code. Of the rest of the Caddyfile only listed fields are shown. Everything else is hidden, and a keyed hash says whether it is the same.
3. **Asked for, not sent around.** The settings go to a member of the cluster when somebody opens the page. The message every 5 s carries hashes only.

## Consequences

- **Positive:** An operator sees which setting differs, what is in force and where to change it.
- **Trade-offs:** Internal addresses and paths of one server show in the dashboard of another. The list of shown fields needs care when a field is added.
- **Enforcement:** tests with one secret of every kind, in the module that makes the list.

## Alternatives Considered

- **Names without values:** safe without a list, but the operator has to sign in to every server to compare.
- **Send the Caddyfile:** it can hold tokens and password hashes anywhere, also in fields of plugins nobody here knows.
- **Share the Caddyfile and apply it:** the deployment and the cluster would then both write it, and one wrong file would reach every server.

## Related

- [`contracts/cluster.md`](../../contracts/cluster.md) section 14
- [RFC-0182](../rfcs/0182-settings-in-force.md)
- [ADR-0010](0010-storeless-p2p-cluster.md)
