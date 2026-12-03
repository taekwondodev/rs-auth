/**
 * Lint: TypeScript, JavaScript, and CSS sources may contain only doc comments.
 *
 * Code must explain itself through names, types, and structure, so plain `//`
 * and `/* *\/` comments are rejected. JSDoc blocks (`/** *\/`) remain allowed,
 * including JSDoc type annotations used by `checkJs`, as do compiler directives
 * (`// @ts-check`, `// @ts-nocheck`, `// @ts-expect-error`, `/// <reference>`).
 * CSS has no doc-comment syntax, so stylesheets may contain no comments at all.
 */
import { readdirSync, readFileSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import ts from "typescript";

const repositoryRoot = resolve(import.meta.dirname, "../../..");
const sourceRoots = ["sdk/ts/src", "sdk/ts/test", "sdk/ts/scripts", "crates/http/assets"];
const scriptKinds = new Map([
  [".ts", ts.ScriptKind.TS],
  [".js", ts.ScriptKind.JS],
]);
const styleExtensions = new Set([".css"]);

function filesUnder(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    return entry.isDirectory() ? filesUnder(path) : [path];
  });
}

function lineAt(source: string, offset: number): number {
  return source.slice(0, offset).split("\n").length;
}

const compilerDirective = /^\/\/(\s*@ts-(check|nocheck|expect-error)\b|\/\s*<reference\s)/;

function isAllowedComment(text: string): boolean {
  const isDocComment = text.startsWith("/**") && text !== "/**/";
  return isDocComment || compilerDirective.test(text);
}

function tokensOf(node: ts.Node, sourceFile: ts.SourceFile): ts.Node[] {
  const children = node.getChildren(sourceFile).filter((child) => !ts.isJSDoc(child));
  return children.length === 0 ? [node] : children.flatMap((child) => tokensOf(child, sourceFile));
}

function plainScriptCommentOffsets(path: string, source: string, scriptKind: ts.ScriptKind) {
  const sourceFile = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true, scriptKind);
  const commentStarts = new Set<number>();
  for (const token of tokensOf(sourceFile, sourceFile)) {
    const triviaComments = [
      ...(ts.getLeadingCommentRanges(source, token.pos) ?? []),
      ...(ts.getTrailingCommentRanges(source, token.pos) ?? []),
    ];
    for (const comment of triviaComments) {
      if (!isAllowedComment(source.slice(comment.pos, comment.end))) {
        commentStarts.add(comment.pos);
      }
    }
  }
  return [...commentStarts].sort((left, right) => left - right);
}

function styleCommentOffsets(source: string): number[] {
  const offsets: number[] = [];
  let openQuote: string | undefined;
  for (let offset = 0; offset < source.length; offset++) {
    const character = source[offset];
    if (openQuote !== undefined) {
      if (character === "\\") {
        offset++;
      } else if (character === openQuote) {
        openQuote = undefined;
      }
    } else if (character === '"' || character === "'") {
      openQuote = character;
    } else if (character === "/" && source[offset + 1] === "*") {
      offsets.push(offset);
    }
  }
  return offsets;
}

function commentOffsets(path: string, source: string): number[] {
  const extension = extname(path);
  const scriptKind = scriptKinds.get(extension);
  if (scriptKind !== undefined) {
    return plainScriptCommentOffsets(path, source, scriptKind);
  }
  if (styleExtensions.has(extension)) {
    return styleCommentOffsets(source);
  }
  return [];
}

const violations = sourceRoots
  .flatMap((root) => filesUnder(join(repositoryRoot, root)))
  .flatMap((path) => {
    const source = readFileSync(path, "utf8");
    return commentOffsets(path, source).map((offset) => {
      const line = lineAt(source, offset);
      const text = source.split("\n")[line - 1]?.trim();
      return `${relative(repositoryRoot, path)}:${line}: ${text}`;
    });
  });

if (violations.length > 0) {
  process.stderr.write(
    `Plain comments are not allowed; rename, extract, or use a JSDoc comment:\n${violations.join("\n")}\n`,
  );
  process.exitCode = 1;
}
