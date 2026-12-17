import { z } from 'zod';

type Json = { [k: string]: unknown };

/**
 * JSON Schema for providers without a zod helper (Gemini, OpenAI-compatible).
 * Strict-mode friendly: every object closes (additionalProperties: false) and lists all its keys as required.
 */
export function zodToJsonSchemaLite(schema: z.ZodType): Json {
  const out = z.toJSONSchema(schema) as Json;
  delete out.$schema;
  close(out);
  return out;
}

function close(node: unknown): void {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    node.forEach(close);
    return;
  }
  const n = node as Json;
  if (n.type === 'object' && n.properties && typeof n.properties === 'object') {
    n.additionalProperties = false;
    n.required = Object.keys(n.properties as Json);
  }
  for (const v of Object.values(n)) close(v);
}
