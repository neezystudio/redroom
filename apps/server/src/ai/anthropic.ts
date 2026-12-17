import Anthropic from '@anthropic-ai/sdk';
import { zodOutputFormat } from '@anthropic-ai/sdk/helpers/zod';
import { AnalysisSchema, SYSTEM_PROMPT, type Analyst, type AnalysisInput, type AnalysisResult } from './types.js';

/**
 * Claude via the official Anthropic SDK.
 * Credentials: ANTHROPIC_API_KEY, or an `ant auth login` profile (the zero-arg client picks either up).
 */
export class AnthropicAnalyst implements Analyst {
  readonly provider = 'anthropic';
  private readonly client: Anthropic;

  constructor(readonly model: string = 'claude-opus-5-5', apiKey?: string) {
    this.client = apiKey ? new Anthropic({ apiKey }) : new Anthropic();
  }

  async analyze(input: AnalysisInput): Promise<AnalysisResult> {
    const response = await this.client.messages.parse({
      model: this.model,
      max_tokens: 16000,
      output_config: { effort: 'high', format: zodOutputFormat(AnalysisSchema) },
      // The system prompt never changes, so it is cached across incidents.
      system: [{ type: 'text', text: SYSTEM_PROMPT, cache_control: { type: 'ephemeral' } }],
      messages: [{ role: 'user', content: `Incident data (JSON):\n${JSON.stringify(input)}` }],
    });

    if (response.stop_reason === 'refusal') {
      const category = response.stop_details?.category ?? 'unspecified';
      throw new Error(`Claude declined to analyse this incident (category: ${category}).`);
    }
    if (response.stop_reason === 'max_tokens') {
      throw new Error('Claude ran out of output tokens before finishing the analysis.');
    }
    if (!response.parsed_output) {
      throw new Error('Claude returned no parsable analysis.');
    }
    return { provider: this.provider, model: response.model, analysis: response.parsed_output };
  }
}
