/**
 * `index.d.ts` is maintained by hand, and `tsc` skips it (`skipLibCheck`). Check
 * that it declares every type that it uses.
 */

const path = require('path');
const ts = require('typescript');
const { expect } = require('chai');

describe('index.d.ts', function () {
  this.timeout(60000);

  it('declares the types of the text and image results', function () {
    const fixture = path.join(__dirname, 'fixtures', 'index-types.ts');
    const program = ts.createProgram([fixture], {
      strict: true,
      skipLibCheck: false,
      noEmit: true,
      target: ts.ScriptTarget.ES2020,
      module: ts.ModuleKind.NodeNext,
      moduleResolution: ts.ModuleResolutionKind.NodeNext,
      esModuleInterop: true,
      types: ['node'],
    });
    const declarations = path.join(__dirname, '..', 'index.d.ts');
    const errors = [fixture, declarations].flatMap((file) => {
      const source = program.getSourceFile(file);
      expect(source, file).to.not.equal(undefined);
      return [
        ...program.getSyntacticDiagnostics(source),
        ...program.getSemanticDiagnostics(source),
      ].map((found) => ts.flattenDiagnosticMessageText(found.messageText, '\n'));
    });
    expect(errors).to.deep.equal([]);
  });
});
