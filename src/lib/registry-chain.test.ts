import { describe, it } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import type { RegistryClient } from "@zkpassport/registry"
import type { SupportedChain } from "@zkpassport/utils"
import {
  findRegistryChain,
  getBundleCertificateRoot,
  REGISTRY_CHAINS,
  unresolvedRegistryChainError,
} from "./registry-chain"

const fixture = JSON.parse(
  readFileSync(join(__dirname, "../test/fixtures/oprf-verify-request.json"), "utf8"),
)

const ROOT = "0x15dbb1200cf70bb3acb7e3f6aef4f725637fe051bd5c7f9d7f5b0e0485520f8c"

/** Registry clients whose certificate root lookups answer from `answers`, recording each lookup */
function stubRegistries(answers: Partial<Record<SupportedChain, boolean | Error>>) {
  const lookups: { chain: SupportedChain; root: string; timestamp?: number }[] = []
  const registryClientFor = (chain: SupportedChain) =>
    ({
      isCertificateRootValid: async (root: string, timestamp?: number) => {
        lookups.push({ chain, root, timestamp })
        const answer = answers[chain] ?? false
        if (answer instanceof Error) throw answer
        return answer
      },
    }) as unknown as RegistryClient
  return { lookups, registryClientFor }
}

describe("findRegistryChain", () => {
  it("picks the first chain whose registry accepts the root, at the given time", async () => {
    const { lookups, registryClientFor } = stubRegistries({
      ethereum_sepolia: true,
      aztec_testnet: true,
    })

    const { chain, checks } = await findRegistryChain(
      ROOT,
      1796900000,
      REGISTRY_CHAINS,
      registryClientFor,
    )

    assert.equal(chain, "ethereum_sepolia")
    assert.deepEqual(checks, [
      { chain: "ethereum", result: "invalid" },
      { chain: "aztec", result: "invalid" },
      { chain: "ethereum_sepolia", result: "valid" },
    ])
    assert.deepEqual(
      lookups.map(({ root, timestamp }) => ({ root, timestamp })),
      Array(3).fill({ root: ROOT, timestamp: 1796900000 }),
    )
  })

  it("moves past a registry it can't read and reports it as an error", async () => {
    const { registryClientFor } = stubRegistries({
      ethereum: new Error("Error reading the registry: 503"),
      aztec: true,
    })

    const { chain, checks } = await findRegistryChain(
      ROOT,
      undefined,
      REGISTRY_CHAINS,
      registryClientFor,
    )

    assert.equal(chain, "aztec")
    assert.deepEqual(checks, [
      { chain: "ethereum", result: "error", error: "Error reading the registry: 503" },
      { chain: "aztec", result: "valid" },
    ])
  })

  it("finds no chain when no registry accepts the root, with every chain's outcome", async () => {
    const { registryClientFor } = stubRegistries({ aztec_testnet: new Error("timeout") })

    const { chain, checks } = await findRegistryChain(
      ROOT,
      undefined,
      REGISTRY_CHAINS,
      registryClientFor,
    )

    assert.equal(chain, undefined)
    assert.deepEqual(checks, [
      { chain: "ethereum", result: "invalid" },
      { chain: "aztec", result: "invalid" },
      { chain: "ethereum_sepolia", result: "invalid" },
      { chain: "aztec_testnet", result: "error", error: "timeout" },
    ])
  })
})

describe("unresolvedRegistryChainError", () => {
  it("says the root is unknown when every registry answered", () => {
    const error = unresolvedRegistryChainError(
      ROOT,
      REGISTRY_CHAINS.map((chain) => ({ chain, result: "invalid" as const })),
    )

    assert.equal(error, `No registry accepts certificate root ${ROOT}`)
  })

  it("says the registries couldn't be read when any lookup failed, within a WebSocket close reason", () => {
    const error = unresolvedRegistryChainError(ROOT, [
      { chain: "ethereum", result: "error", error: "fetch failed" },
      { chain: "aztec", result: "invalid" },
      { chain: "ethereum_sepolia", result: "invalid" },
      { chain: "aztec_testnet", result: "invalid" },
    ])

    assert.equal(error, `Could not read every registry for certificate root ${ROOT}`)
    assert.ok(Buffer.byteLength(error) <= 123)
  })
})

describe("getBundleCertificateRoot", () => {
  it("reads a chip read's certificate root from its DSC proof", () => {
    assert.equal(
      getBundleCertificateRoot(fixture.proofs),
      "0x072aff3903d44b6c047b184bb63d8204b9d060ea0a424eb6e84e6db172b1a822",
    )
  })

  it("finds none in a bundle without a DSC or Aadhaar proof", () => {
    const withoutBaseProofs = fixture.proofs.filter(
      (p: { name?: string }) => !p.name?.startsWith("sig_check_dsc"),
    )
    assert.equal(getBundleCertificateRoot(withoutBaseProofs), undefined)
  })
})
