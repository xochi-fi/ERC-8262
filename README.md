# ERC-8262: Zero-Knowledge Compliance Oracle

Reference implementation of [ERC-8262](ERC-8262.md) ([ethereum/ERCs#1747](https://github.com/ethereum/ERCs/pull/1747)), a standard for zero-knowledge AML and sanctions compliance proofs on Ethereum. A user proves a compliance statement about private inputs and the Oracle records an attestation. A verifier checks the proof and learns only the answer. What an operator stores and discloses off-chain is outside this standard.

Unlike view keys (Railgun, Panther), compliance is proven at transaction time, not reconstructed from transactions disclosed to an auditor afterwards.

## Proof types

| Type                | ID   | Assertion                          | What stays hidden   | Circuit                 |
| ------------------- | ---- | ---------------------------------- | ------------------- | ----------------------- |
| Compliance          | 0x01 | "Risk score below threshold"       | Signals, score      | compliance              |
| Risk Score          | 0x02 | "Score > X" or "Score in [X,Y]"    | Exact score         | risk_score              |
| Pattern             | 0x03 | "No structuring detected"          | Transaction history | pattern                 |
| Attestation         | 0x04 | "Valid credential exists"          | Credential details  | attestation             |
| Membership          | 0x05 | "Address in authorized set S"      | Which element       | membership              |
| Non-membership      | 0x06 | "Address NOT in sanctions list S"  | List contents       | non_membership          |
| Compliance (signed) | 0x07 | Compliance + provider sig          | Signals, score, sig | compliance_signed       |
| Risk Score (signed) | 0x08 | Risk Score + provider sig          | Exact score, sig    | risk_score_signed       |
| Compliance (M-of-N) | 0x09 | M of N independent providers agree | Per-provider data   | compliance_multi_signed |

Inputs, validation rules and gas per type: [ERC-8262.md §Proof Types](ERC-8262.md#proof-types). Jurisdiction thresholds and policy: [§Jurisdiction Configuration](ERC-8262.md#jurisdiction-configuration), [§Jurisdiction Policy](ERC-8262.md#jurisdiction-policy).

### Policy tiers (non-normative)

One value an integrator can filter on. Not part of the standard.

| Tier                | Proof types      | Notes                                                                                     |
| ------------------- | ---------------- | ----------------------------------------------------------------------------------------- |
| Sanctions-only      | 0x06             | The registered root is the trust anchor                                                   |
| One signed attestor | 0x07, 0x08       | 0x07 is refused in US, SG and UAE; 0x08 has no jurisdiction floor                         |
| Two attestors       | 0x09 with M >= 2 | M is not stored on-chain; check the public inputs against `publicInputsHash`. M counts registered signers; whether they are independent is per deployment ([disclosure](docs/DEPLOYMENT.md#trust-tier-disclosure-erc8262-testnet-v2)) |
| Credential          | 0x04             | Provider-published credential root. On the v4 testnet provider 4's credentials attest personhood, not KYC: filter on `provider_id` ([disclosure](docs/DEPLOYMENT.md#v4-provider-4-2026-12-08)) |
| Self-attested       | 0x01, 0x02, 0x03 | Not for exchange-facing receipts                                                          |

## Architecture

```mermaid
flowchart TD
    Client["client / dApp"]
    Oracle["ERC8262Oracle<br/>attestation storage, 8 registries<br/>jurisdiction policy, replay, ratchet"]
    Router["ERC8262Verifier<br/>proofType router"]
    Verifiers["9 generated UltraHonk verifiers<br/>(0x01 .. 0x09)"]
    Settlement["SettlementRegistry<br/>tradeId binding for split proofs"]

    Client -->|"submitCompliance"| Oracle
    Oracle -->|"verify (view)"| Router
    Router --> Verifiers
    Settlement -.->|"getHistoricalProof"| Oracle
```

Each proof type has its own Noir circuit and bb-generated verifier. The router maps proofType to verifier; the Oracle never calls a verifier directly. Proof flow, client-side proving, submission errors, retroactive flagging and the SettlementRegistry: [docs/INTEGRATION.md](docs/INTEGRATION.md).

## Trust model

Used by: [Xochi](https://xochi.fi).

An attestation proves the published circuit ran correctly on private inputs, bound to the submitter (`msg.sender`) and recorded once. It does not prove the inputs were honest:

- **Self-attested (0x01-0x03).** Unsigned signals and PATTERN transaction history are private witnesses the user chooses. All-zero signals prove "low risk"; a cherry-picked subset proves "no structuring". `provider_set_hash` names registered providers, not what they returned.
- **Signed (0x07-0x09).** An in-circuit ECDSA signature from a registered signer key closes that gap, but only where a real provider signs; no major AML provider does today.
- **Credential (0x04).** The root is signed by a provider key and checked on-chain; whether the off-chain issuance was honest stays off-chain.
- **Identity is public.** Every attestation names its submitter address in cleartext. Identity privacy needs a separate layer (ERC-5564 stealth addresses, relayers).

A GUARDIAN can invalidate an issued attestation. The tiers do not compose into one "is this user compliant" answer. Full breakdown: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Quickstart

Needs [Foundry](https://book.getfoundry.sh/getting-started/installation), [Noir](https://noir-lang.org/docs/getting_started/installation) and [Barretenberg](https://github.com/AztecProtocol/aztec-packages/tree/master/barretenberg) at the versions in [`.tool-versions`](.tool-versions) (`make check-toolchain`).

```bash
forge install
npm install      # only for make test-sdk
make build
make test        # Solidity
make test-all    # Solidity + Noir + TS SDK + scripts
make help
```

Repository layout, toolchain pinning, circuit workflow and generated verifiers: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Deployments

Testnet v4 (`audit-candidate-1`) is recorded in [`deployments/<chainId>.json`](deployments/) ([schema](deployments/README.md)) on Base Sepolia (`84532`) and Ethereum Sepolia (`11155111`); staging runs v2 until its cutover (disclosure: [v2](docs/DEPLOYMENT.md#trust-tier-disclosure-erc8262-testnet-v2)). Main may differ from deployed v4; v4 operations build from `9e62ca8` and xochi-sdk `e9602cab` ([v4](docs/DEPLOYMENT.md#v4-audit-candidate-1-9e62ca8-2026-12-07)). Deploy and bootstrap runbook: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). Mainnet after audit.

## Security

No external audit yet. Do not use in production. Report vulnerabilities to security@xochi.fi.

## Related

- [ERC Draft](ERC-8262.md): the ERC-8262 specification
- [`@xochi/sdk`](https://github.com/xochi-fi/xochi-sdk): typed proving and submission SDK
- [nahualli](https://github.com/xochi-fi/nahualli): vanity stealth key grinder for ERC-5564
- [ERC-5564](https://eips.ethereum.org/EIPS/eip-5564): stealth addresses (complementary)
- [ERC-6538](https://eips.ethereum.org/EIPS/eip-6538): stealth meta-address registry
- [Noir Language](https://noir-lang.org/): ZK circuit language by Aztec
- [Barretenberg](https://github.com/AztecProtocol/aztec-packages): UltraHonk proving backend

## License

Reference implementation: [CC0-1.0](LICENSE) (public domain).
