import { zodToJsonSchemaLite } from './schema.js';
import { AnalysisSchema, SYSTEM_PROMPT, type Analyst, type AnalysisInput, type AnalysisResult } from './types.js';

/**
 * Any server that speaks the OpenAI Chat Completions format: OpenAI, OpenRouter, Groq, Together,
 * a local Ollama or vLLM (no data leaves your network), etc.
 * Credentials: OPENAI_API_KEY (optional for local servers) and OPENAI_BASE_URL.
 */
export class OpenAICompatibleAnalyst implements Analyst {
  readonly provider = 'openai-compatible';

  constructor(readonly model: string, private readonly baseUrl: string, private readonly apiKey?: string) {}

  async analyze(input: AnalysisInput): Promise<AnalysisResult> {
    const res = await fetch(`${this.baseUrl.replace(/\/$/, '')}/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(this.apiKey ? { authorization: `Bearer ${this.apiKey}` } : {}) },
      body: JSON.stringify({
        model: this.model,
        messages: [
          { role: 'system', content: SYSTEM_PROMPT },
          { role: 'user', content: `Incident data (JSON):\n${JSON.stringify(input)}` },
        ],
        response_format: { type: 'json_schema', json_schema: { name: 'analysis', strict: true, schema: zodToJsonSchemaLite(AnalysisSchema) } },
      }),
      signal: AbortSignal.timeout(120000),
    });
    if (!res.ok) throw new Error(`${this.baseUrl} HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
    const body = (await res.json()) as { choices?: { message?: { content?: string; refusal?: string } }[]; model?: string };
    const msg = body.choices?.[0]?.message;
    if (msg?.refusal) throw new Error(`Model declined: ${msg.refusal}`);
    if (!msg?.content) throw new Error('Model returned no content');
    return { provider: this.provider, model: body.model ?? this.model, analysis: AnalysisSchema.parse(JSON.parse(msg.content)) };
  }
}
