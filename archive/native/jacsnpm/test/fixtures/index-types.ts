// Compiled by test/index-types.test.js, never run.
import type { JacsSimpleAgent, VerifyTextResult } from '../../index';
import type { VerifyTextResult as SimpleVerifyTextResult } from '../../simple';

export async function results(agent: JacsSimpleAgent): Promise<void> {
  const signed = await agent.signText('a.md');
  const added: number = signed.signers_added;
  const text = await agent.verifyText('a.md');
  const valid: boolean = text.valid;
  const signers: string[] = (text.signatures ?? []).map((entry) => entry.signer_id);
  const image = await agent.signImage('a.png', 'b.png');
  const out: string = image.out_path;
  const checked = await agent.verifyImage('b.png');
  if (typeof checked.status === 'object') {
    const reason: string = checked.status.malformed;
    void reason;
  }
  void [added, valid, signers, out];
}

// Both modules must describe the same answer.
export const toSimple = (result: VerifyTextResult): SimpleVerifyTextResult => result;
export const toIndex = (result: SimpleVerifyTextResult): VerifyTextResult => result;
