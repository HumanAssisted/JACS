/**
 * Type checks as a strict application does them. `index.d.ts` is maintained by
 * hand, and `tsc` skips it (`skipLibCheck`).
 */

const path = require('path');
const ts = require('typescript');
const { expect } = require('chai');

/** The errors in a fixture and in the declarations that it uses. */
function typeErrors(fixtureName, declarationNames) {
  const fixture = path.join(__dirname, 'fixtures', fixtureName);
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
  const declarations = declarationNames.map((name) => path.join(__dirname, '..', name));
  return [fixture, ...declarations].flatMap((file) => {
    const source = program.getSourceFile(file);
    expect(source, file).to.not.equal(undefined);
    return [
      ...program.getSyntacticDiagnostics(source),
      ...program.getSemanticDiagnostics(source),
    ].map((found) => ts.flattenDiagnosticMessageText(found.messageText, '\n'));
  });
}

describe('Type declarations', function () {
  this.timeout(60000);

  it('index.d.ts declares the types of the text and image results', function () {
    expect(typeErrors('index-types.ts', ['index.d.ts'])).to.deep.equal([]);
  });

  it('unsignedPaths takes a function for the request type of the framework', function () {
    expect(typeErrors('middleware-types.ts', [])).to.deep.equal([]);
  });
});
