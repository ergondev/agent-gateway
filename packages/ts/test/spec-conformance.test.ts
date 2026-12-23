import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  assertDirectHttpAllowed,
  classifyHttpStatus,
  collectInferenceResponse,
  GatewayClientError,
  normalizeError,
  SUPPORTED_PROVIDERS,
  validateInferenceRequest,
  type GatewayErrorCode,
  type InferenceRequest,
  type InferenceResponse,
  type OAuthGuardInput,
  type StreamEvent,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const SCHEMAS_DIR = path.join(REPO_ROOT, "spec", "schemas");
const VECTORS_DIR = path.join(REPO_ROOT, "spec", "vectors");

interface JsonSchema {
  readonly $schema?: string;
  readonly $id?: string;
  readonly $ref?: string;
  readonly $defs?: Readonly<Record<string, JsonSchema>>;
  readonly type?: string | readonly string[];
  readonly enum?: readonly unknown[];
  readonly const?: unknown;
  readonly required?: readonly string[];
  readonly properties?: Readonly<Record<string, JsonSchema>>;
  readonly additionalProperties?: boolean | JsonSchema;
  readonly items?: JsonSchema;
  readonly minItems?: number;
  readonly minLength?: number;
  readonly minimum?: number;
  readonly maximum?: number;
  readonly exclusiveMinimum?: number;
  readonly oneOf?: readonly JsonSchema[];
  readonly anyOf?: readonly JsonSchema[];
}

const SCHEMA_FILES = [
  "inference-request.schema.json",
  "stream-event.schema.json",
  "inference-response.schema.json",
  "usage-metrics.schema.json",
  "gateway-error.schema.json",
] as const;

const VECTOR_FILES = [
  "streaming-events.json",
  "error-taxonomy.json",
  "cancellation.json",
] as const;

function readJson<T>(filePath: string): T {
  return JSON.parse(readFileSync(filePath, "utf8")) as T;
}

const schemaRegistry = new Map<string, JsonSchema>(
  SCHEMA_FILES.map((name) => [name, readJson<JsonSchema>(path.join(SCHEMAS_DIR, name))]),
);

function resolveJsonPointer(root: JsonSchema, pointer: string): JsonSchema {
  if (!pointer || pointer === "#") {
    return root;
  }
  const segments = pointer
    .replace(/^#\//, "")
    .split("/")
    .map((s) => s.replace(/~1/g, "/").replace(/~0/g, "~"));
  let current: unknown = root;
  for (const seg of segments) {
    if (current && typeof current === "object" && seg in current) {
      current = (current as Record<string, unknown>)[seg];
    } else {
      throw new Error(`Unresolved JSON pointer "${pointer}"`);
    }
  }
  return current as JsonSchema;
}

function resolveRef(
  ref: string,
  currentFile: string,
): { readonly file: string; readonly schema: JsonSchema } {
  const [filePart, fragmentPart] = ref.split("#");
  const targetFile = filePart ? path.basename(filePart) : currentFile;
  const targetRoot = schemaRegistry.get(targetFile);
  if (!targetRoot) {
    throw new Error(`Unknown schema file "${targetFile}" referenced from "${currentFile}"`);
  }
  const pointer = fragmentPart ? `#${fragmentPart}` : "#";
  return { file: targetFile, schema: resolveJsonPointer(targetRoot, pointer) };
}

function matchesType(value: unknown, expectedType: string): boolean {
  switch (expectedType) {
    case "object":
      return value !== null && typeof value === "object" && !Array.isArray(value);
    case "array":
      return Array.isArray(value);
    case "string":
      return typeof value === "string";
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "boolean":
      return typeof value === "boolean";
    case "null":
      return value === null;
    default:
      return false;
  }
}

function validateAgainstSchema(
  value: unknown,
  schema: JsonSchema,
  currentFile: string,
  instancePath = "$",
): string[] {
  if (schema.$ref) {
    const resolved = resolveRef(schema.$ref, currentFile);
    return validateAgainstSchema(value, resolved.schema, resolved.file, instancePath);
  }

  const errors: string[] = [];

  if (schema.const !== undefined && value !== schema.const) {
    errors.push(`${instancePath}: expected const ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}`);
  }

  if (schema.enum !== undefined && !schema.enum.includes(value)) {
    errors.push(`${instancePath}: value ${JSON.stringify(value)} not in enum`);
  }

  if (schema.type !== undefined) {
    const allowedTypes = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!allowedTypes.some((t) => matchesType(value, t))) {
      errors.push(`${instancePath}: expected type ${allowedTypes.join("|")}, got ${typeof value}`);
      return errors;
    }
  }

  if (typeof value === "string" && schema.minLength !== undefined && value.length < schema.minLength) {
    errors.push(`${instancePath}: string length ${value.length} < minLength ${schema.minLength}`);
  }

  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) {
      errors.push(`${instancePath}: ${value} < minimum ${schema.minimum}`);
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      errors.push(`${instancePath}: ${value} > maximum ${schema.maximum}`);
    }
    if (schema.exclusiveMinimum !== undefined && value <= schema.exclusiveMinimum) {
      errors.push(`${instancePath}: ${value} <= exclusiveMinimum ${schema.exclusiveMinimum}`);
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      errors.push(`${instancePath}: array length ${value.length} < minItems ${schema.minItems}`);
    }
    if (schema.items) {
      value.forEach((item, index) => {
        errors.push(...validateAgainstSchema(item, schema.items!, currentFile, `${instancePath}[${index}]`));
      });
    }
  }

  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    if (schema.required) {
      for (const reqKey of schema.required) {
        if (!(reqKey in obj)) {
          errors.push(`${instancePath}: missing required property "${reqKey}"`);
        }
      }
    }
    if (schema.properties) {
      for (const [key, propSchema] of Object.entries(schema.properties)) {
        if (key in obj) {
          errors.push(...validateAgainstSchema(obj[key], propSchema, currentFile, `${instancePath}.${key}`));
        }
      }
    }
    if (schema.additionalProperties !== undefined) {
      const known = new Set(Object.keys(schema.properties ?? {}));
      for (const key of Object.keys(obj)) {
        if (known.has(key)) {
          continue;
        }
        if (schema.additionalProperties === false) {
          errors.push(`${instancePath}: unexpected additional property "${key}"`);
        } else if (typeof schema.additionalProperties === "object") {
          errors.push(
            ...validateAgainstSchema(
              obj[key],
              schema.additionalProperties,
              currentFile,
              `${instancePath}.${key}`,
            ),
          );
        }
      }
    }
  }

  if (schema.oneOf) {
    const matches = schema.oneOf.filter(
      (branch) => validateAgainstSchema(value, branch, currentFile, instancePath).length === 0,
    ).length;
    if (matches !== 1) {
      errors.push(`${instancePath}: expected exactly 1 oneOf match, got ${matches}`);
    }
  }

  if (schema.anyOf) {
    const matches = schema.anyOf.filter(
      (branch) => validateAgainstSchema(value, branch, currentFile, instancePath).length === 0,
    ).length;
    if (matches < 1) {
      errors.push(`${instancePath}: expected at least 1 anyOf match, got 0`);
    }
  }

  return errors;
}

function validateFile(schemaFile: (typeof SCHEMA_FILES)[number], value: unknown): string[] {
  const schema = schemaRegistry.get(schemaFile);
  if (!schema) {
    throw new Error(`Missing schema ${schemaFile}`);
  }
  return validateAgainstSchema(value, schema, schemaFile);
}

async function* toAsyncIterable<T>(items: readonly T[]): AsyncIterable<T> {
  for (const item of items) {
    yield item;
  }
}

interface StreamingVectorCase {
  readonly id: string;
  readonly request: InferenceRequest;
  readonly events: readonly StreamEvent[];
  readonly expectedResponse: InferenceResponse;
}

interface StreamingVectorsFile {
  readonly cases: readonly StreamingVectorCase[];
}

interface ErrorTaxonomyFile {
  readonly retryableDefaults: Readonly<Record<GatewayErrorCode, boolean>>;
  readonly httpStatusMappings: readonly {
    readonly status: number;
    readonly code: GatewayErrorCode;
    readonly retryable: boolean;
  }[];
  readonly errorPayloadSamples: readonly Record<string, unknown>[];
  readonly oauthGuardCases: readonly {
    readonly id: string;
    readonly input: OAuthGuardInput;
    readonly expected: "allow" | "reject";
    readonly expectedCode?: GatewayErrorCode;
    readonly expectedRetryable?: boolean;
  }[];
}

interface CancellationCase {
  readonly id: string;
  readonly request?: InferenceRequest;
  readonly events?: readonly Record<string, unknown>[];
  readonly nativeError?: { readonly name: string; readonly message: string };
  readonly context?: { readonly provider?: string; readonly model?: string };
  readonly expectedOutcome: "error" | "response";
  readonly expectedError?: {
    readonly code: GatewayErrorCode;
    readonly retryable: boolean;
  };
  readonly expectedResponse?: InferenceResponse;
}

interface CancellationVectorsFile {
  readonly cases: readonly CancellationCase[];
}

describe("Cross-language contract spec conformance", () => {
  it("aligns schema ProviderId enum with SUPPORTED_PROVIDERS and excludes Kimi from all schemas and vectors", () => {
    const requestSchema = schemaRegistry.get("inference-request.schema.json")!;
    const providerEnum = requestSchema.$defs?.["ProviderId"]?.enum;
    expect(providerEnum).toEqual([...SUPPORTED_PROVIDERS]);

    for (const file of SCHEMA_FILES) {
      const raw = readFileSync(path.join(SCHEMAS_DIR, file), "utf8");
      expect(raw.toLowerCase()).not.toContain("kimi");
      expect(raw.toLowerCase()).not.toContain("moonshot");
    }

    for (const file of VECTOR_FILES) {
      const raw = readFileSync(path.join(VECTORS_DIR, file), "utf8");
      expect(raw.toLowerCase()).not.toContain("kimi");
      expect(raw.toLowerCase()).not.toContain("moonshot");
    }
  });

  it("rejects non-conforming payloads in schema validation", () => {
    expect(
      validateFile("inference-request.schema.json", {
        provider: "openai",
        model: "gpt-4o-mini",
      }).length,
    ).toBeGreaterThan(0);

    expect(
      validateFile("inference-request.schema.json", {
        provider: "openai",
        model: "gpt-4o-mini",
        prompt: "hi",
        authMode: "oauth",
      }).length,
    ).toBeGreaterThan(0);

    expect(
      validateFile("usage-metrics.schema.json", {
        inputTokens: -1,
        outputTokens: 0,
        reasoningTokens: 0,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
        costUsdMicros: 0,
      }).length,
    ).toBeGreaterThan(0);
  });

  it("matches golden streaming event vectors and collects identical InferenceResponse objects", async () => {
    const vectors = readJson<StreamingVectorsFile>(path.join(VECTORS_DIR, "streaming-events.json"));
    expect(vectors.cases.length).toBeGreaterThan(0);

    for (const testCase of vectors.cases) {
      expect(validateFile("inference-request.schema.json", testCase.request), testCase.id).toEqual([]);
      expect(() => validateInferenceRequest(testCase.request)).not.toThrow();

      for (const event of testCase.events) {
        expect(validateFile("stream-event.schema.json", event), `${testCase.id}:${event.type}`).toEqual([]);
      }

      expect(
        validateFile("inference-response.schema.json", testCase.expectedResponse),
        testCase.id,
      ).toEqual([]);
      expect(
        validateFile("usage-metrics.schema.json", testCase.expectedResponse.usage),
        testCase.id,
      ).toEqual([]);

      const collected = await collectInferenceResponse(
        testCase.request,
        toAsyncIterable(testCase.events),
      );
      expect(collected, testCase.id).toEqual(testCase.expectedResponse);
    }
  });

  it("matches golden error taxonomy, HTTP status classification, and P0 OAuth guard vectors", () => {
    const vectors = readJson<ErrorTaxonomyFile>(path.join(VECTORS_DIR, "error-taxonomy.json"));
    const errorSchema = schemaRegistry.get("gateway-error.schema.json")!;
    const schemaCodes = errorSchema.$defs?.["GatewayErrorCode"]?.enum as readonly GatewayErrorCode[];

    expect(Object.keys(vectors.retryableDefaults).sort()).toEqual([...schemaCodes].sort());

    for (const [code, expectedRetryable] of Object.entries(vectors.retryableDefaults) as [
      GatewayErrorCode,
      boolean,
    ][]) {
      const err = new GatewayClientError(code, "conformance check");
      expect(err.retryable, code).toBe(expectedRetryable);
    }

    for (const mapping of vectors.httpStatusMappings) {
      const code = classifyHttpStatus(mapping.status);
      expect(code, `HTTP ${mapping.status}`).toBe(mapping.code);
      expect(new GatewayClientError(code, "status check").retryable, `HTTP ${mapping.status}`).toBe(
        mapping.retryable,
      );
    }

    for (const sample of vectors.errorPayloadSamples) {
      expect(validateFile("gateway-error.schema.json", sample), String(sample["code"])).toEqual([]);
    }

    for (const guardCase of vectors.oauthGuardCases) {
      if (guardCase.expected === "allow") {
        expect(() => assertDirectHttpAllowed(guardCase.input), guardCase.id).not.toThrow();
      } else {
        let caught: unknown;
        try {
          assertDirectHttpAllowed(guardCase.input);
        } catch (err) {
          caught = err;
        }
        expect(caught, guardCase.id).toBeInstanceOf(GatewayClientError);
        const gwErr = caught as GatewayClientError;
        expect(gwErr.code, guardCase.id).toBe(guardCase.expectedCode);
        expect(gwErr.retryable, guardCase.id).toBe(guardCase.expectedRetryable);
      }
    }
  });

  it("matches golden cancellation vectors", async () => {
    const vectors = readJson<CancellationVectorsFile>(path.join(VECTORS_DIR, "cancellation.json"));
    expect(vectors.cases.length).toBeGreaterThan(0);

    for (const testCase of vectors.cases) {
      if (testCase.request) {
        expect(validateFile("inference-request.schema.json", testCase.request), testCase.id).toEqual([]);
      }

      if (testCase.events && testCase.request) {
        for (const rawEvent of testCase.events) {
          expect(validateFile("stream-event.schema.json", rawEvent), testCase.id).toEqual([]);
        }

        const hydratedEvents: StreamEvent[] = testCase.events.map((raw) => {
          if (raw["type"] === "error") {
            const rawErr = raw["error"] as {
              code: GatewayErrorCode;
              message: string;
              provider?: string;
              model?: string;
              statusCode?: number;
              retryable?: boolean;
            };
            return {
              ...(raw as Record<string, unknown>),
              error: new GatewayClientError(rawErr.code, rawErr.message, {
                provider: rawErr.provider,
                model: rawErr.model,
                statusCode: rawErr.statusCode,
                retryable: rawErr.retryable,
              }),
            } as unknown as StreamEvent;
          }
          return raw as unknown as StreamEvent;
        });

        if (testCase.expectedOutcome === "error") {
          await expect(
            collectInferenceResponse(testCase.request, toAsyncIterable(hydratedEvents)),
            testCase.id,
          ).rejects.toMatchObject({
            name: "GatewayClientError",
            code: testCase.expectedError?.code,
            retryable: testCase.expectedError?.retryable,
          });
        } else {
          expect(
            validateFile("inference-response.schema.json", testCase.expectedResponse),
            testCase.id,
          ).toEqual([]);
          const collected = await collectInferenceResponse(
            testCase.request,
            toAsyncIterable(hydratedEvents),
          );
          expect(collected, testCase.id).toEqual(testCase.expectedResponse);
        }
      } else if (testCase.nativeError) {
        const nativeErr = new Error(testCase.nativeError.message);
        nativeErr.name = testCase.nativeError.name;
        const normalised = normalizeError(nativeErr, testCase.context);
        expect(normalised).toBeInstanceOf(GatewayClientError);
        expect(normalised.code, testCase.id).toBe(testCase.expectedError?.code);
        expect(normalised.retryable, testCase.id).toBe(testCase.expectedError?.retryable);
      }
    }
  });
});
