# Staging issuer evidence for ERC-8262 #28 and xochi-fi/xochi#992

On 2026-12-17 from 00:52 to 00:53 UTC, **K0 and K13 passed** on Ethereum
Sepolia (11155111) and Base Sepolia (84532). **K14 is blocked on both**
pending the provider 1 publisher revoker. No revocation was attempted.
This covers typed issuance only. The proof, revocation and expiry cases in
[the original v4 run](28-v4.md) were outside this rerun.

## Deployment and method

- Read-only `docker ps` checks confirmed the running provider issuers and
  signers on both chains were healthy on `e9602cab82b7-f32db9959cf5`.
  Both World ID issuers were healthy on `e9602cab82b7-34b98c9eef6e`.
  The issuer SDK revision from the deployment pins and image tags was
  `e9602cab82b7f6a6a1e0caab90feb121fc8cbe39`. All four staging
  `GET /healthz` checks returned OK for the expected chain and provider.
  Only provider 1 received credential requests.
- A temporary Node runner used `scripts/lib/credential-request.ts` at
  ERC-8262 `028d13aec730766d91f5712d9d1785de0b8fa745` and the issuance
  sequence from `scripts/qualify-credential.ts`. We used `cast wallet new` to create
  one fresh testnet holder for both chains
  (`0xA9B20B7C0595ee1869B2689b0DA997A78138CD07`) and removed the encrypted
  keystore after the run.
- Per chain, `cast wallet sign --data` signed three EIP-712 requests with
  distinct nonces, the staging issuer origin, chain ID and v4 Oracle
  `0x8d4C0fE05503Fb2e693bC315fe617BB675A10557`. Each
  `POST /credentials` returned HTTP 200 for that holder, provider 1,
  credential type 1 and a distinct root. B preserves the three-request
  sequence for K13. No K12 proof was generated.
- For every root, `getCredentialRoot` returned provider 1, the timestamp
  below and `revoked=false`. Each linked publication receipt succeeded
  from `getProviderPublisher(1)` (`0x295549B486Ace7ca2DA74CAFc03A0D25245da9D3`)
  to the v4 Oracle. The `CredentialRootPublished` logs matched the provider,
  root and timestamp.

| Chain | Case | Root | registeredAt | Block and publication receipt |
| --- | --- | --- | ---: | --- |
| Ethereum Sepolia | K0 (A) pass | `0x01c38fa6c9e7425262c917d54e05209150d6d46e8bcfecfc0f00ee10dbd9ac37` | 1797468768 | [12352876](https://sepolia.etherscan.io/tx/0x8f36785fd20505857d15e9a283c0ec803b8a2fd270e65df16f4a71db49a6718f) |
| Ethereum Sepolia | B setup | `0x0c64be4cc1e7e4510e628d3706d2ce62ce103283bbf2ddcbcb4a2bb329c67d61` | 1797468780 | [12352877](https://sepolia.etherscan.io/tx/0x650765ae4d41218e8ce55dcca641ec0ea37f33c97fafa603a95063e0955b186b) |
| Ethereum Sepolia | K13 (C) pass | `0x0289ea7a52f6eef0c9a276bc7fab2de707dede77563f0b98e3306587186d2fb8` | 1797468792 | [12352878](https://sepolia.etherscan.io/tx/0xbec57c46a6fd25bd8cbb181d1920a39dc6d63068b3347647ff1d80662706d076) |
| Base Sepolia | K0 (A) pass | `0x1dc6082455f0777cf6368fd794af24215cf8f2d8ff4191dac0d23045c7fd7cc7` | 1797468769 | [72734505](https://sepolia.basescan.org/tx/0xe93bedf7f34ec7e9193600f4772c54f26dcc781348cdea5441844b0b8aa2cc09) |
| Base Sepolia | B setup | `0x1c48ff5a0457d76dfd1b23bc775d62776f55a9f299735ae39a5d795df7c10fef` | 1797468775 | [72734534](https://sepolia.basescan.org/tx/0x160e761039b288cb07f043df5969e753cb19edd74b5853864f54f35464041b89) |
| Base Sepolia | K13 (C) pass | `0x2c5330242cda1cdffcdbf23ab21b30ba67e14a73423e50ba8c5d3e5710a2b6cd` | 1797468779 | [72734554](https://sepolia.basescan.org/tx/0x3ed7bb0eace81bd05c9e0b28c437b06be1be5232e00a9c6eb81260a0d07720e9) |
