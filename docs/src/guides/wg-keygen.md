# WireGuard Key Generation

Generate a WireGuard keypair, store the private key as an agenix secret,
and print the public key to stdout:

```sh
secret-manager wg-keygen age/secrets/hosts/myhost/wireguard-private.age
```

Requires `wg` (WireGuard tools) on `PATH`.

## Legacy workflows

### Rauthy env-file bootstrap

`rauthy-env` is a legacy helper for initial env-file bootstrap when a Rauthy
deployment uses an agenix environment file. On supported Rauthy versions, prefer
`nix-provenance`'s generated provisioning API key instead of a static
`BOOTSTRAP_API_KEY_SECRET` and keep server encryption/cluster secret setup
separate. Pass the destination explicitly:

```sh
secret-manager rauthy-env age/secrets/rauthy-env.age
```

For an existing database, restore or edit the matching env file instead of
regenerating it with `--force`: replacing `ENC_KEYS` breaks decryption of
persisted signing keys and OIDC client secrets.

This generates:

- Encryption keys (via `rauthy generate-enc-key`)
- Cluster secrets (via `rauthy generate-secrets`)
- An Argon2id password hash (interactive prompt)
- A bootstrap API key secret

### Gerrit cookies

Encrypt Gerrit `.gitcookies` into an agenix secret:

```sh
secret-manager gerrit-cookies ~/.gitcookies age/secrets/gerrit-cookies.age
```

Cookie lines are normalized (commas → tabs) before encryption.
