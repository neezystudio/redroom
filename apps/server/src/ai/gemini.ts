import { zodToJsonSchemaLite } from './schema.js';
import { AnalysisSchema, SYSTEM_PROMPT, type Analyst, type AnalysisInput, type AnalysisResult } from './types.js';

/**
 * Google Gemini (the model family behind Google Antigravity) over the public Generative Language REST API.
 * Credentials: GEMINI_API_KEY from Google AI Studio.
 */
export class GeminiAnalyst implements Analyst {
  readonly provider = 'gemini';

  constructor(readonly model: string, private readonly apiKey: string) {}

  async analyze(input: AnalysisInput): Promise<AnalysisResult> {
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(this.model)}:generateContent`;
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-goog-api-key': this.apiKey },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: SYSTEM_PROMPT }] },
        contents: [{ role: 'user', parts: [{ text: `Incident data (JSON):\n${JSON.stringify(input)}` }] }],
        generationConfig: { responseMimeType: 'application/json', responseJsonSchema: zodToJsonSchemaLite(AnalysisSchema) },
      }),
      signal: AbortSignal.timeout(120000),
    });
    if (!res.ok) throw new Error(`Gemini HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
    const body = (await res.json()) as { candidates?: { content?: { parts?: { text?: string }[] }; finishReason?: string }[] };
    const text = body.candidates?.[0]?.content?.parts?.map((p) => p.text ?? '').join('') ?? '';
    if (!text) throw new Error(`Gemini returned no content (finishReason: ${body.candidates?.[0]?.finishReason ?? 'none'})`);
    return { provider: this.provider, model: this.model, analysis: AnalysisSchema.parse(JSON.parse(text)) };
  }
}
