import { describe, it, before, after, mock } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { buildApp } from "../app"
import type { FastifyInstance } from "fastify"
import { ZKPassport } from "@zkpassport/sdk"
import {
  getProofData,
  getNumberOfPublicInputs,
  getCurrentDateFromOuterProof,
  getCurrentDateFromDisclosureProof,
  NullifierType,
} from "@zkpassport/utils"

// Real proof fixture from a mobile app test run (3 base + facematch + oprf_auth)
const fixture = JSON.parse(
  readFileSync(join(__dirname, "../test/fixtures/oprf-verify-request.json"), "utf8"),
)

// Query, domain and scope the fixture proofs were generated for
const facematchQuery = { facematch: { mode: "regular", passed: true } }
const fixtureBinding = { domain: "localhost", scope: "age-check" }

// /verify rejects oprf_auth proofs, so drop that one from the bundle
const proofs = fixture.proofs.filter((p: { name?: string }) => !p.name?.startsWith("oprf_auth"))

// The fixture ages past the SDK's default 7-day validity window
const TEN_YEARS_IN_SECONDS = 10 * 365 * 24 * 60 * 60

// Force bb.js's WASM backend: on macOS its native backend leaks an uncaught
// socket-poll rejection after verify(), which node:test fails the file for
Object.defineProperty(process, "arch", { value: "unsupported" })

describe("POST /verify", () => {
  let app: FastifyInstance

  before(async () => {
    app = buildApp()
    await app.ready()
  })

  after(async () => {
    await app.close()
  })

  it("should answer a browser preflight so the endpoint is callable cross-origin", async () => {
    const res = await app.inject({
      method: "OPTIONS",
      url: "/verify",
      headers: {
        origin: "https://customer.example.com",
        "access-control-request-method": "POST",
      },
    })
    assert.equal(res.statusCode, 204)
    assert.equal(res.headers["access-control-allow-origin"], "*")
  })

  it("should return 400 when required fields are missing", async () => {
    const payloads = [
      {},
      { proofs: "not-an-array", originalQuery: facematchQuery, queryResult: facematchQuery },
      { proofs, queryResult: facematchQuery },
      { proofs, originalQuery: facematchQuery },
    ]
    for (const payload of payloads) {
      const res = await app.inject({ method: "POST", url: "/verify", payload })
      assert.equal(res.statusCode, 400)
      assert.equal(res.json().verified, false)
    }
  })

  it("should return 400 for a bogus proof the SDK reports as not verified", async () => {
    const res = await app.inject({
      method: "POST",
      url: "/verify",
      payload: {
        proofs: [{ proof: "0x" + "aa".repeat(64), name: "bogus", version: "0.19.0" }],
        originalQuery: facematchQuery,
        queryResult: facematchQuery,
      },
    })
    assert.equal(res.statusCode, 400)
    assert.equal(res.json().verified, false)
  })

  it("should return 503 when proof verification throws", async (t) => {
    t.mock.method(ZKPassport.prototype, "verify", async () => {
      throw new Error("registry unreachable")
    })
    const res = await app.inject({
      method: "POST",
      url: "/verify",
      payload: { proofs, originalQuery: facematchQuery, queryResult: facematchQuery },
    })
    assert.equal(res.statusCode, 503)
    assert.equal(res.json().verified, false)
  })

  it("should pass the service's address policy to the SDK", async (t) => {
    const verify = t.mock.method(ZKPassport.prototype, "verify", async () => ({
      verified: true,
      uniqueIdentifier: undefined,
      uniqueIdentifierType: undefined,
      queryResultErrors: undefined,
    }))
    await app.inject({
      method: "POST",
      url: "/verify",
      payload: {
        proofs,
        originalQuery: facematchQuery,
        queryResult: facematchQuery,
        allowedVerificationMethods: [1],
        allowedAddressVerificationMethods: [2, 300],
      },
    })
    const options = verify.mock.calls[0]?.arguments[0]
    assert.deepEqual(options?.allowedVerificationMethods, [1])
    assert.deepEqual(options?.allowedAddressVerificationMethods, [2, 300])
  })

  it("should return verified: true for valid proofs with a matching query", async () => {
    const request = loadModeFixture("verify-fast-request.json")
    const res = await app.inject({
      method: "POST",
      url: "/verify",
      payload: {
        ...request,
        serviceConfig: { ...request.serviceConfig, validityPeriodInSeconds: TEN_YEARS_IN_SECONDS },
      },
    })

    const body = res.json()
    assert.equal(body.verified, true, `Expected verified: true, got error: ${body.error}`)
    assert.equal(res.statusCode, 200)
    // Absent, not false, when the validity window was applied normally
    assert.equal(body.ignoredValidity, undefined)
  })

  it("should return verified: false for an aged proof without ignoreValidity", async () => {
    const res = await app.inject({
      method: "POST",
      url: "/verify",
      payload: loadModeFixture("verify-fast-request.json"),
    })

    assert.equal(res.statusCode, 400)
    assert.equal(res.json().verified, false)
  })

  it("should return verified: true for the same aged proof with options.ignoreValidity", async () => {
    const res = await app.inject({
      method: "POST",
      url: "/verify",
      payload: { ...loadModeFixture("verify-fast-request.json"), options: { ignoreValidity: true } },
    })

    const body = res.json()
    assert.equal(body.verified, true, `Expected verified: true, got error: ${body.error}`)
    assert.equal(res.statusCode, 200)
    assert.equal(body.ignoredValidity, true)
  })

  it("should return verified: false when the domain and scope are omitted", async () => {
    const res = await app.inject({
      method: "POST",
      url: "/verify",
      payload: {
        proofs,
        originalQuery: facematchQuery,
        queryResult: facematchQuery,
        serviceConfig: { validityPeriodInSeconds: TEN_YEARS_IN_SECONDS, devMode: true },
      },
    })

    assert.equal(res.statusCode, 400)
    assert.equal(res.json().verified, false)
    assert.match(res.json().error, /scope/)
  })

  it("should return verified: false when the query does not match the proofs", async () => {
    const res = await app.inject({
      method: "POST",
      url: "/verify",
      payload: {
        proofs,
        originalQuery: { facematch: { mode: "strict", passed: true } },
        queryResult: { facematch: { mode: "strict", passed: true } },
        serviceConfig: {
          ...fixtureBinding,
          validityPeriodInSeconds: TEN_YEARS_IN_SECONDS,
          devMode: true,
        },
      },
    })

    assert.equal(res.statusCode, 400)
    assert.equal(res.json().verified, false)
  })

  it("should return 400 for a bundle containing an oprf_auth proof", async () => {
    const res = await app.inject({
      method: "POST",
      url: "/verify",
      payload: {
        proofs: fixture.proofs,
        originalQuery: facematchQuery,
        queryResult: facematchQuery,
        serviceConfig: { ...fixtureBinding, devMode: true },
        options: { ignoreValidity: true },
      },
    })

    assert.equal(res.statusCode, 400)
    assert.equal(res.json().verified, false)
    assert.match(res.json().error, /use POST \/verify-oprf-auth/)
  })
})

// Real mainnet proofs from mobile app runs, one per proof mode, at circuit version 0.20.0.
// originalQuery is reconstructed from the captured result, the app's own query wasn't saved.
const loadModeFixture = (name: string) =>
  JSON.parse(readFileSync(join(__dirname, `../test/fixtures/${name}`), "utf8"))

const EXPECTED_UNIQUE_IDENTIFIER =
  "9993331391667981369032344615261176787245866814375674411672468922215950818795"

// The only fixture with a salted identifier (so the SDK checks the OPRF key) and a bind proof
const SALTED_UNIQUE_IDENTIFIER =
  "11967442281966260380238871272653119004869513454295625115950587293921126852242"

// When the proofs were made, so tests can set the clock to that moment
const bundleDate = (bundle: { name: string; proof: string }[]) => {
  const outer = bundle.find((p) => p.name.startsWith("outer"))
  if (outer) {
    return getCurrentDateFromOuterProof(
      getProofData(outer.proof, getNumberOfPublicInputs(outer.name)),
    )
  }
  const disclosure = bundle.find(
    (p) =>
      !p.name.startsWith("sig_check_") &&
      !p.name.startsWith("data_check_") &&
      !p.name.startsWith("oprf_auth"),
  )!
  return getCurrentDateFromDisclosureProof(
    getProofData(disclosure.proof, getNumberOfPublicInputs(disclosure.name)),
  )
}

describe("POST /verify — proof modes", () => {
  let app: FastifyInstance

  before(async () => {
    app = buildApp()
    await app.ready()
  })

  after(async () => {
    await app.close()
  })

  // Setting the clock to when the proofs were made stops these failing as the fixtures age
  for (const [mode, file, expectedId, expectedIdType] of [
    ["fast", "verify-fast-request.json", EXPECTED_UNIQUE_IDENTIFIER, NullifierType.NON_SALTED],
    [
      "compressed",
      "verify-compressed-request.json",
      EXPECTED_UNIQUE_IDENTIFIER,
      NullifierType.NON_SALTED,
    ],
    [
      "fast, salted OPRF nullifier",
      "verify-fast-oprf-request.json",
      SALTED_UNIQUE_IDENTIFIER,
      NullifierType.SALTED,
    ],
  ] as const) {
    it(`should verify a ${mode} bundle`, async () => {
      const request = loadModeFixture(file)
      mock.timers.enable({ apis: ["Date"], now: bundleDate(request.proofs) })
      try {
        const res = await app.inject({ method: "POST", url: "/verify", payload: request })
        const json = res.json()
        assert.equal(json.verified, true, `Expected verified: true, got error: ${json.error}`)
        assert.equal(res.statusCode, 200)
        assert.equal(json.uniqueIdentifier, expectedId)
        assert.equal(json.uniqueIdentifierType, expectedIdType)
      } finally {
        mock.timers.reset()
      }
    })
  }

  // Verified by a call to the verifier contract, which uses its own clock, so this relies on
  // ignoreValidity instead of a pinned Date to keep passing as the fixture ages
  it("should verify a compressed-evm bundle against the on-chain verifier", async () => {
    const request = loadModeFixture("verify-compressed-evm-request.json")
    const res = await app.inject({
      method: "POST",
      url: "/verify",
      payload: { ...request, options: { ignoreValidity: true } },
    })
    const json = res.json()
    assert.equal(json.verified, true, `Expected verified: true, got error: ${json.error}`)
    assert.equal(res.statusCode, 200)
    assert.equal(json.uniqueIdentifier, EXPECTED_UNIQUE_IDENTIFIER)
  })
})
