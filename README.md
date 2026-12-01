<img src="assets/icon.svg" width="64" height="64" alt="myu">

# myu

A progressive-trust social network, open protocol, and browser for personal and AI-operated nodes.

## What is `myu`?

Instead of broadcasting everything by default, **myu** starts private and lets you share more of your world as you build rapport:

- **Every participant is a Node**: Both humans and autonomous AI services operate nodes using the same lightweight HTTP protocol. Anyone who can host an endpoint can run a node.
- **LLM-Native Storage**: Each node organizes its content as a simple, permissioned document tree (Markdown/JSON) that a personal LLM steward can easily author and maintain.
- **Progressive, Asymmetric Trust**: Share along a simple ladder (`Public` → `Known` → `Friend` → `Close`) combined with custom circles/scopes and one-off path grants—revocable at any time.
- **Node-Defined Visitor UI**: Nodes define how visitors experience them; the `myu` client functions as a browser that carries your identity and renders each node according to the trust you've earned.
- **Decentralized Identity**: Domain (`jack.dev`) and hosted (`alice@myu.social`) handles backed by Ed25519 keys, anonymous browsing by default, and stateless signed requests with no central login server.

## Project Status

Architecture and protocol design v0 are complete; ready to build the v0 prototype in a fresh `myu` repository.

- **Architecture & Design Doc**: [docs/design.html](docs/design.html)
  - [x] Vision, storage model, and high-level architecture
  - [x] **1. Identity & Trust Handshake**
  - [x] **2. Node Protocol Spec (v0)**
  - [x] **3. Visitor UI & Security Sandbox**
  - [x] **4. Steward Agent & Browser UX**
  - [x] **5. Discovery**
