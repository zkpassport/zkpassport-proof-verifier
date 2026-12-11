import type { FastifyInstance, RouteHandler } from "fastify"
import type { ProofResult, SupportedChain } from "@zkpassport/utils"
import {
  getProofData,
  getNumberOfPublicInputs,
  getCommitmentInFromDisclosureProof,
  getCurrentDateFromDisclosureProof,
} from "@zkpassport/utils"
import { VerificationTier, ZKPassport } from "@zkpassport/sdk"
import { IGNORE_VALIDITY_SECONDS } from "../validity"
import { verifyOprfAuthProof } from "../lib/oprf-auth-proof"
import {
  findRegistryChain,
  getBundleCertificateRoot,
  unresolvedRegistryChainError,
} from "../lib/registry-chain"

interface VerifyOprfRequest {
  blinded_unique_identifier: string
  proofs: ProofResult[]
}

interface VerifyOprfResponse {
  verified: boolean
  error?: string
}

// The base proofs differ by credential: three for a chip read, one for an attested ID or Aadhaar
const MIN_PROOF_COUNT = 3

// oprf_auth circuit has 3 public inputs: comm_in (1 input) + (x, y) blinded query point (2 outputs)
const OPRF_AUTH_PUBLIC_INPUT_COUNT = 3

export async function verifyOprfRoute(fastify: FastifyInstance) {
  const handler: RouteHandler<{ Body: VerifyOprfRequest; Reply: VerifyOprfResponse }> = async (
    request,
    reply,
  ) => {
    const startedAt = Date.now()
    const log = request.log.child({ route: "verify-oprf-auth" })

    const { blinded_unique_identifier, proofs } = request.body

    const isDevMode = (request.query as { devmode?: string } | undefined)?.devmode === "true"

    log.info(
      { event: "received", proofCount: Array.isArray(proofs) ? proofs.length : null, devMode: isDevMode },
      "verify-oprf-auth request received",
    )

    if (!blinded_unique_identifier || !proofs || !Array.isArray(proofs)) {
      log.warn({ event: "bad_request", reason: "missing_fields" }, "Missing required fields")
      return reply.status(400).send({
        verified: false,
        error: "Missing required fields: blinded_unique_identifier, proofs",
      })
    }

    if (proofs.length < MIN_PROOF_COUNT) {
      log.warn(
        { event: "bad_request", reason: "proof_count", proofCount: proofs.length },
        "Unexpected number of subproofs",
      )
      return reply.status(400).send({
        verified: false,
        error: `Expected at least ${MIN_PROOF_COUNT} subproofs (base + facematch + oprf_auth), got ${proofs.length}`,
      })
    }

    try {
      // Verify proofs include a facematch and an oprf_auth proof
      const facematchProof = proofs.find((p) => p.name?.startsWith("facematch"))
      const oprfAuthProof = proofs.find(
        (p) => p.name?.startsWith("oprf_auth") || p.name?.startsWith("oprf-auth"),
      )

      if (!facematchProof?.proof) {
        log.warn({ event: "missing_proof", proof: "facematch" }, "Missing required facematch proof")
        return reply.status(400).send({
          verified: false,
          error: "Missing required facematch proof",
        })
      }

      if (!oprfAuthProof?.proof) {
        log.warn({ event: "missing_proof", proof: "oprf_auth" }, "Missing required oprf_auth proof")
        return reply.status(400).send({
          verified: false,
          error: "Missing required oprf_auth proof",
        })
      }

      // Verify blinded_unique_identifier matches oprf_auth public output
      // oprf_auth outputs (x, y) on BabyJubJub as public outputs (indices 1 and 2)
      const oprfAuthData = getProofData(oprfAuthProof.proof, OPRF_AUTH_PUBLIC_INPUT_COUNT)
      const blindedX = BigInt(oprfAuthData.publicInputs[1]).toString(16).padStart(64, "0")
      const blindedY = BigInt(oprfAuthData.publicInputs[2]).toString(16).padStart(64, "0")
      const expectedBlindedId = `0x${blindedX}${blindedY}`

      if (blinded_unique_identifier.toLowerCase() !== expectedBlindedId.toLowerCase()) {
        log.warn(
          { event: "mismatch", check: "blinded_unique_identifier" },
          "blinded_unique_identifier does not match oprf_auth proof output",
        )
        return reply.status(400).send({
          verified: false,
          error: "blinded_unique_identifier does not match oprf_auth proof output",
        })
      }
      const facematchData = getProofData(
        facematchProof.proof,
        getNumberOfPublicInputs(facematchProof.name!),
      )
      const facematchCommIn = getCommitmentInFromDisclosureProof(facematchData)
      const oprfAuthCommIn = BigInt(oprfAuthData.publicInputs[0])

      if (facematchCommIn !== oprfAuthCommIn) {
        log.warn(
          { event: "mismatch", check: "comm_in" },
          "oprf_auth comm_in does not match facematch comm_in",
        )
        return reply.status(400).send({
          verified: false,
          error: "oprf_auth comm_in does not match facematch comm_in",
        })
      }

      // The bundle carries no bind, so the registry that holds its certificate root checks it. The
      // SDK checks roots as of the face match's date, so the lookup uses that date too.
      let registryChain: SupportedChain | undefined
      const certificateRoot = getBundleCertificateRoot(proofs)
      if (certificateRoot) {
        const rootTimestamp = Math.floor(
          getCurrentDateFromDisclosureProof(facematchData).getTime() / 1000,
        )
        const { chain, checks } = await findRegistryChain(certificateRoot, rootTimestamp)
        if (!chain) {
          log.warn(
            {
              event: "verification_failed",
              check: "registry_chain",
              certificateRoot,
              checks,
              durationMs: Date.now() - startedAt,
            },
            "No registry accepts the certificate root",
          )
          // An OPRF node relays this as a WebSocket close reason, which holds 123 bytes
          return reply.status(400).send({
            verified: false,
            error: unresolvedRegistryChainError(certificateRoot, checks),
          })
        }
        registryChain = chain
        log.info(
          { event: "registry_chain", chain },
          "Picked the registry holding the certificate root",
        )
      }

      // The SDK verifies the identity proofs (commitment chain + cryptographic verification) and
      // rejects any proof it has no check for, so the oprf_auth proof is verified apart from it.
      log.info({ event: "sdk_verify_start" }, "Running ZKPassport SDK proof verification")
      const zkpassport = new ZKPassport("*")
      const { verified, queryResultErrors } = await zkpassport.verify({
        proofs: proofs.filter((p) => p !== oprfAuthProof),
        // Ignore facematch validation in dev mode
        originalQuery: { facematch: { mode: isDevMode ? "regular" : "strict", passed: true } },
        queryResult: { facematch: { mode: isDevMode ? "regular" : "strict", passed: true } },
        devMode: isDevMode,
        allowedVerificationMethods: [
          VerificationTier.GOVERNMENT_SIGNED,
          VerificationTier.DEVICE_ATTESTED,
        ],
        validity: isDevMode ? IGNORE_VALIDITY_SECONDS : undefined,
        verifierMode: "local",
        config: registryChain ? { registryChain } : undefined,
      } as any)

      if (!verified) {
        log.warn(
          { event: "verification_failed", durationMs: Date.now() - startedAt, queryResultErrors },
          "SDK reported proof verification failed",
        )
        return reply.status(400).send({
          verified: false,
          error: `Proof verification failed: ${JSON.stringify(queryResultErrors ?? {})}`,
        })
      }

      if (oprfAuthProof.version !== facematchProof.version) {
        log.warn({ event: "mismatch", check: "version" }, "oprf_auth circuit version differs")
        return reply.status(400).send({
          verified: false,
          error: "oprf_auth proof must be of the same circuit version as the other proofs",
        })
      }

      if (!(await verifyOprfAuthProof(oprfAuthProof, isDevMode))) {
        log.warn(
          { event: "verification_failed", proof: "oprf_auth", durationMs: Date.now() - startedAt },
          "oprf_auth proof verification failed",
        )
        return reply.status(400).send({
          verified: false,
          error: "Proof verification failed: oprf_auth proof is not valid",
        })
      }

      log.info(
        { event: "verified", durationMs: Date.now() - startedAt },
        "verify-oprf-auth succeeded",
      )
      return reply.send({ verified: true })
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unknown verification error"
      log.error({ err, event: "error", durationMs: Date.now() - startedAt }, "Proof verification threw")
      return reply.status(400).send({
        verified: false,
        error: message,
      })
    }
  }

  fastify.post<{ Body: VerifyOprfRequest; Reply: VerifyOprfResponse }>("/verify-oprf-auth", handler)
  fastify.post<{ Body: VerifyOprfRequest; Reply: VerifyOprfResponse }>("/oprf/verify", handler)
}
