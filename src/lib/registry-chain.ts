import { createRegistryClient, type RegistryClient } from "@zkpassport/registry"
import {
  AADHAAR_CIRCUIT_NAME,
  getCertificateRegistryRootFromAadhaarProof,
  getMerkleRootFromDSCProof,
  getNumberOfPublicInputs,
  getProofData,
  type ProofResult,
  type SupportedChain,
} from "@zkpassport/utils"

/**
 * The chains whose registries an OPRF auth bundle's certificate root may come from. The app proves
 * each request against its bound chain's registry, and the bundle carries no bind, so the root
 * itself says which registry checks the bundle. Ethereum comes first because every other registry
 * mirrors its roots, and on Aztec only after a delay.
 */
export const REGISTRY_CHAINS: readonly SupportedChain[] = [
  "ethereum",
  "aztec",
  "ethereum_sepolia",
  "aztec_testnet",
]

export type RegistryChainCheck =
  | { chain: SupportedChain; result: "valid" | "invalid" }
  | { chain: SupportedChain; result: "error"; error: string }

/**
 * The certificate registry root the bundle's base proofs commit to: the DSC proof's for a chip
 * read, the Aadhaar proof's for Aadhaar. An attested ID commits to none.
 */
export function getBundleCertificateRoot(proofs: ProofResult[]): string | undefined {
  for (const proof of proofs) {
    if (!proof.name || typeof proof.proof !== "string") continue
    if (proof.name.startsWith("sig_check_dsc")) {
      const proofData = getProofData(
        proof.proof,
        getNumberOfPublicInputs(proof.name, proof.version),
      )
      return `0x${getMerkleRootFromDSCProof(proofData).toString(16).padStart(64, "0")}`
    }
    if (proof.name === AADHAAR_CIRCUIT_NAME) {
      const proofData = getProofData(
        proof.proof,
        getNumberOfPublicInputs(proof.name, proof.version),
      )
      return `0x${getCertificateRegistryRootFromAadhaarProof(proofData).toString(16).padStart(64, "0")}`
    }
  }
  return undefined
}

/**
 * The first of `chains` whose registry accepts the certificate root at `timestamp`, with the
 * outcome of each chain asked. A chain whose registry can't be read counts as an error, not as a
 * registry without the root, so a failed lookup can tell an RPC outage from an unknown root.
 */
export async function findRegistryChain(
  certificateRoot: string,
  timestamp: number | undefined,
  chains: readonly SupportedChain[] = REGISTRY_CHAINS,
  registryClientFor: (chain: SupportedChain) => RegistryClient = createRegistryClient,
): Promise<{ chain: SupportedChain | undefined; checks: RegistryChainCheck[] }> {
  const checks: RegistryChainCheck[] = []
  for (const chain of chains) {
    try {
      const valid = await registryClientFor(chain).isCertificateRootValid(
        certificateRoot,
        timestamp,
      )
      checks.push({ chain, result: valid ? "valid" : "invalid" })
      if (valid) return { chain, checks }
    } catch (error) {
      checks.push({
        chain,
        result: "error",
        error: error instanceof Error ? error.message : String(error),
      })
    }
  }
  return { chain: undefined, checks }
}

/**
 * The error for a certificate root no registry accepted. The root is only called unknown when every
 * registry answered: a failed lookup means it may be on a registry that couldn't be read.
 */
export function unresolvedRegistryChainError(
  certificateRoot: string,
  checks: readonly RegistryChainCheck[],
): string {
  if (checks.some((check) => check.result === "error")) {
    return `Could not read every registry for certificate root ${certificateRoot}`
  }
  return `No registry accepts certificate root ${certificateRoot}`
}
