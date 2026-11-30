# AI-BOM gateway: pricing record and key custody (UIP-07C)

The optional Cisco AI-BOM phase reaches the model provider through the gateway
(`src/workers/gateway/gateway.py`). The files in this directory are placeholders. The operator supplies the OpenAI API key.

| File | What it is |
|---|---|
| `no-key` | An **empty** placeholder mounted as the `provider_key` secret when the operator supplies none. The gateway then reports `key_present: false` and refuses every dispatch. |
| `pricing.json` | An **example, deliberately expired** pricing record. The gateway refuses every dispatch unless the record is present, parses, equals the program's constants (model `gpt-6-luna`, 1,050,000-token context, 16,384 completion tokens, 500/750 nUSD per token, reservation 538,000,000 nUSD) and is inside its validity window (at most 14 days from `verified_on`). |

## What the operator does for a live validation (L1, not part of this change)

L1 needs its own owner authorization naming key custody, model, ceilings and runs. For the supported operator workflow, see the
[with-llm requirements](../../../README.md#optional-cisco-ai-bom-and-lab-assistant) and run these commands from the repository root:

```sh
python3 tools/setup_with_llm.py
python3 tools/start.py --profile with-llm
```

Setup uses a user-readable key file outside the checkout or saves the supplied key there with user-only access. It asks the operator to confirm the official
pricing, token-count billing, and that the provider project uses neither regional or data-residency processing nor default Fast processing.
It writes a local pricing record with UTC verification and expiry timestamps. The launcher mounts the key file as a Docker secret for the gateway and Lab Assistant provider.

To renew pricing, rerun setup. If the gateway is running when setup replaces the mounted pricing file, restart using the command setup prints.
The gateway needs the restart to read the replacement file. Carry forward any custom project and port.

The shared US$5.00 validation ceiling lives in the append-only spend ledger (`gateway-ledger` volume). **There is no reset path in the program**: a new
ceiling is a new owner decision and a new (empty) ledger volume, made deliberately by the operator.

## What the gateway keeps

Counts, job ids, status classes and nUSD amounts only. It processes repository file names and code excerpts **in memory** to forward them ("ephemeral
processing", not "no scanned data"); it keeps no request or response body, prompt, token, key or crash dump.
