# klarion-protocol

Official signed edge wire protocol specification, OpenAPI 3.1 schema and deterministic conformance test vectors for **Klarion Guard** (`https://klarion.sh`).

Use this repository to build, audit or verify Klarion Guard client adapters in any language (Ruby, Java, C#, Elixir, C++, NGINX/Lua or custom edge workers).

## Contents

- [`SPEC.md`](./SPEC.md) — Complete wire protocol specification (request signing, `v1` response MAC, JA4H hashing, HTTP enforcement rules and privacy guarantees).
- [`openapi.yaml`](./openapi.yaml) — OpenAPI 3.1.0 schema for `POST /v1/decision`.
- [`vectors/conformance-vectors.json`](./vectors/conformance-vectors.json) — Deterministic HMAC-SHA256, `v1` response MAC, JA4H, IP extraction, method-override and UTF-8 truncation test vectors.
- [`verify-vectors.mjs`](./verify-vectors.mjs) — Zero-dependency Node.js (>=20) conformance runner (`node verify-vectors.mjs`).

## Verify Test Vectors

```bash
node verify-vectors.mjs
```

## Official SDKs Implementing This Protocol

- JavaScript / TypeScript: [`klarionsh/klarion-guard-js`](https://github.com/klarionsh/klarion-guard-js)
- Python: [`klarionsh/klarion-guard-python`](https://github.com/klarionsh/klarion-guard-python)
- Go: [`klarionsh/klarion-guard-go`](https://github.com/klarionsh/klarion-guard-go)
- PHP / Laravel: [`klarionsh/klarion-guard-laravel`](https://github.com/klarionsh/klarion-guard-laravel)
- Rust / Axum: [`klarionsh/klarion-axum`](https://github.com/klarionsh/klarion-axum)

## License

MIT
