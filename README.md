# klarion-protocol

Wire protocol specification, OpenAPI 3.1 schema and conformance test vectors for [Klarion Guard](https://klarion.sh).

Use this repo if you are writing or auditing a Klarion Guard client in Ruby, Java, C#, Elixir, C++, NGINX/Lua or another runtime.

## Files

- [`SPEC.md`](./SPEC.md): request signing, `v1` response MAC, JA4H hashing, HTTP enforcement rules and privacy limits.
- [`openapi.yaml`](./openapi.yaml): OpenAPI 3.1.0 definition for `POST /v1/decision`.
- [`vectors/conformance-vectors.json`](./vectors/conformance-vectors.json): test vectors for HMAC-SHA256, `v1` response MAC, JA4H, IP extraction, method override and UTF-8 truncation.
- [`verify-vectors.mjs`](./verify-vectors.mjs): Node.js 20+ verifier script (`node verify-vectors.mjs`).

## Run Conformance Check

```bash
node verify-vectors.mjs
```

## Official Clients

- JS / TS: [`klarionsh/klarion-guard-js`](https://github.com/klarionsh/klarion-guard-js)
- Python: [`klarionsh/klarion-guard-python`](https://github.com/klarionsh/klarion-guard-python)
- Go: [`klarionsh/klarion-guard-go`](https://github.com/klarionsh/klarion-guard-go)
- PHP / Laravel: [`klarionsh/klarion-guard-laravel`](https://github.com/klarionsh/klarion-guard-laravel)
- Rust / Axum: [`klarionsh/klarion-axum`](https://github.com/klarionsh/klarion-axum)

## License

MIT
